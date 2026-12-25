# Protected offline verification on Pop!_OS

**16 December 2026 UTC.** The recovery verifier read all 54,293,076 bytes of the six files previously recorded as gaps. It reported no differences on the original disk. On a disposable copy it identified exactly six changed files, even though their sizes, permissions, owners, groups and modification times were unchanged. All 12 SHA-256 digests agreed with independent `sha256sum` results. The [earlier test](UEFI-VM-TESTS.md) records the original limitation.

## What was read

| File on the system volume | Mode | Bytes |
| --- | --- | ---: |
| `/boot/System.map-6.16.3-76061603-generic` | 0600 | 9,912,824 |
| `/boot/System.map-7.2.15-76070215-generic` | 0600 | 11,055,501 |
| `/boot/vmlinuz-6.16.3-76061603-generic` | 0600 | 16,101,888 |
| `/boot/vmlinuz-7.2.15-76070215-generic` | 0600 | 17,220,096 |
| `/etc/sudoers` | 0440 | 1,671 |
| `/etc/sudoers.d/README` | 0440 | 1,096 |

All six were owned by UID and GID 0. The recovery account was UID 1000. No file permissions were relaxed for the verifier.

## Results

| Operation | Exit | Observed result |
| --- | ---: | --- |
| Collect as an ordinary user without the reader | 2 | 24,841 entries, six gaps corresponding exactly to the table |
| Collect with `--protected` | 0 | 24,841 entries, six protected digests and zero gaps |
| Check original volumes | 0 | Zero changes and complete coverage within scope |
| Check altered copy | 1 | Six changes, all six in `protected_content_changes`, no gaps |
| Check the ordinary reference in protected mode | 2 | Six `newly_verified` paths, no spurious changes, historical gaps retained |
| Use a protected reference without the flag, or supply a wrong reference digest | 2 | Comparison refused |
| Use a helper in the recovery user's home directory | 2 | Rejected before elevation, empty JSON output |
| Invoke the helper as an ordinary user, against the running root, a writable ext4 fixture or the FAT volume | 2 | Each request refused |
| Present an unexpected hard link or a separate versioned kernel symlink | 2 | Reader rejected both fixtures |

The privileged reader reported the system device and inode, UID 65534 and six records. A comparison with a fresh sudo password prompt at the recovery terminal and a manifest on standard input produced the same result as cached authentication. The Python verifier retained the same ordinary account in both cases.

The extra symlink test used a small guest-only loop image. The guest logged two write errors for that loop device during unmount after the writable-to-read-only remount test. I repeated the check with a fresh read-only mount using `noload`, confirmed the symlink was present and observed the same refusal without additional errors. None of the compared virtual disks used this loop device.

## Test setup

- A disposable QEMU/KVM guest used six virtual CPUs, 9 GiB RAM, virtual UEFI, systemd-boot and Pop!_OS 22.04 LTS x86-64 with kernel `7.2.15-76070215-generic`. The guest had no network adapter, host share or host disk passthrough. The installation was prepared from [System76 build 58](https://iso.pop-os.org/22.04/amd64/intel/58/pop-os_22.04_amd64_intel_58.iso), SHA-256 `4e1c5e391062c79dc611ce383c2a709fecac36798ebd81444a734fd41252608e`, and distribution packages. The recovery system had Python 3.10, sudo 1.9.9 and libssl3 3.0.2.
- The recovery guest booted its own writable overlay. QEMU presented the reference ext4 disk, the separate FAT EFI disk, the two fixture overlays and the ISO as read-only devices. The recovery OS mounted ext4 with `ro,noload,nosuid,nodev,noexec`, EFI with `ro,nosuid,nodev,noexec` and the verified tools image with `ro,nosuid,nodev,exec`. The workflow is in the [recovery guide](../legacy-core/PLATFORM.md#offline-verification-from-a-trusted-recovery-environment).
- A separate disposable fixture VM had replaced the contents of those six files with inert zero bytes on one overlay. The altered disk was never booted. Independent `stat` outputs matched on mode, UID, GID, length and nanosecond modification time. The recovery guest separately ran `/usr/bin/sha256sum` for each file on each disk and compared the results by path with the JSON. A second overlay tested unsafe links.
- The guest passed **103 automated tests** across `tests.py` (13), `test_audit.py` (12), `test_decisions.py` (10), `test_security.py` (27), `test_resilience.py` (15), `test_platform.py` (14) and [test_offline_reader.py](../../../tests/offline_rescue/test_offline_reader.py) (12). The reader source also passed GCC's static analyzer with warnings treated as errors.
- The ISO SHA-256 measured inside the VM was `9534c2e52ae941d8220aba6190cd199b51db25349ec48d4f3be566c9bfd7a823`. The reader and Python script both passed the on-image checksum check. The desktop package remains 2.2.1 and contains neither recovery tool. No installation on the host was involved.

## Reviewing the build

The [C source](../../../native/offline/offline-reader.c) and [build script](../../../packaging/build-offline-reader.sh) accompany the executable. An ordinary account with a suitable Linux toolchain and OpenSSL headers can run `./build-offline-reader.sh` in a fresh copy of the source directory. The build in this run reproduced the distributed executable byte for byte. Different toolchains or library versions can change the result. Run `./test_offline_reader.py` and `./test_platform.py` without privileges.

The supplementary ISO was made with `genisoimage -r -J -uid 0 -gid 0 -V HAVTOOLS` from a fresh directory containing `offline.py`, `offline-reader.c`, `hearthav-offline-reader`, `build-offline-reader.sh` and a `checksums` file produced there by `sha256sum offline.py hearthav-offline-reader`. ISO timestamps can vary. Independently verify any recovery media you build.

This is an integrity comparison against a known reference. It does not classify malware, validate the original system or attest to physical firmware. No live malware, kernel implant or physical firmware was used.
