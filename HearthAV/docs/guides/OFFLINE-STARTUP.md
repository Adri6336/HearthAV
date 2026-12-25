# Scan before the system volume mounts

This guide covers **Prepare scan…**. For the graphical **Prepare Rescue…** option and the bootable USB image, see [HearthAV Rescue](RESCUE.md).

[Verify the offline companion](VERIFY.md) before installing it, and keep a working way to boot normally. The startup image comes from the installed system, including its running kernel, startup hooks and local ClamAV data. If you suspect tampering with any of these, use [independent recovery media](RECOVERY.md).

## What the scan covers

HearthAV opens the resolved **ext4 root volume** through a read-only device mapping before the normal root mount. It examines regular files, including those belonging to other users. It skips links and special entries. Separate filesystems such as a separate home partition, boot volume and EFI partition are outside the scan. No files are quarantined or repaired at startup.

The boot scanner uses one to six workers according to available memory and CPUs. Each worker loads the same signature database before the volume is mounted and handles one open file at a time. Completion order can vary. Pressing **Q** stops dispatch and lets in-flight files finish. A failed worker, inconsistent database or expired worker deadline interrupts the scan.

The offline scanner keeps the standard static samples. For sampled ELF and MZ binaries up to 256 MiB it also runs the binary rules on all bytes together. The corresponding script limit is 8 MiB. A failed extra pass leaves the sampling warning in place. The signature scan accepts nonempty files up to 256 MiB. Individual checks have additional limits, including HearthProbe's own analysis budgets.

Offline ZIP metadata inspection accepts up to 8,192 entries and 512 KiB of directory data. It checks streamed entries with signed 32-bit data descriptors against the directory and local headers. For supported encrypted ZIPs with visible filenames it checks those names while reporting the unreadable contents. Ambiguous or unreadable directories still produce gaps. During ClamAV scanning the extra embedded-content check examines up to 64 KiB per layer, 8,192 layers and 64 MiB total. ClamAV has a 180-second per-file time budget in the boot build.

### Compatibility

**1.0 Scope & Current Constraints**

- **Supported in 1.0:** Debian-family `amd64` desktops with Python 3.10+, systemd 249+, UEFI, **`systemd-boot`**, **`initramfs-tools`**, an **`ext4` root volume**, **`dpkg`** package provenance (`hearth-provenance`), PolicyKit, `libclamav12` and local FreshClam databases. The kernel needs device mapper, private mount and network namespaces, seccomp and Landlock ABI 3 or newer.
- **Not yet supported in 1.0 (planned):** `dracut` (Fedora, RHEL, Rocky, AlmaLinux, openSUSE), `mkinitcpio` (Arch), `GRUB2` bootloaders, unified kernel images, non-`ext4` root filesystems (`btrfs`, `xfs`), and RPM/`pacman` package provenance oracles are not supported in 1.0 and are planned for future releases.
- An explicit default matching the running [Type 1 boot entry](https://uapi-group.org/specifications/specs/boot_loader_specification/), with a matching kernel in `/boot`, one initrd and one `root=UUID=…` or `root=PARTUUID=…`. Custom boot options, simultaneous one-time boot requests, GRUB and unified kernel images are unsupported. Use the normal Linux unlock process for encrypted roots.
- A writable, administrator-controlled EFI system partition mounted at `/boot/efi`. The generated image must leave at least 64 MiB free. Allow space under `/var/lib` for the build, at least 5 GiB of usable RAM and a local desktop account with UID 1000–59999.

## Run a scan

1. Install [HearthAV](../../../README.md#install-hearthav) as your usual user. The guided installer embeds the matching offline companion automatically; if installing it manually from [GitHub Releases](https://github.com/Adri6336/HearthAV/releases), run `sudo apt install ./HearthAV-Offline-amd64.deb`. The package provides a fixed helper and a return service. Installing it does not request a restart.
2. Finish system updates, restart normally if the kernel changed and let FreshClam finish updating. Connect power. Open **Offline scan → Prepare scan…**. Read the scope and authorize preparation. It checks compatibility, builds a temporary image and adds a dedicated entry. The default entry stays in place.
3. **Save work in every session.** Choose **Restart and scan…** and confirm. Alternatively choose **Discard preparation…**. Restart from the app within 24 hours of preparation and before another boot. Avoid hibernating or applying kernel updates in between.
4. If Linux prompts for disk unlock, use its normal prompt. The console shows loading, elapsed time, file and directory counts, volume, signatures, matches, reviews and coverage gaps. Press **Q** to stop. While a large file finishes, the clock keeps running and the console acknowledges the request. The summary waits up to 12 seconds. Press **Enter** to continue sooner.
5. After login, open **Overview → Offline report** or **Offline scan**. Expand any group to inspect filenames and reasons. Use **Save a private copy…** with a new filename to keep the report before the next attempt.
6. Before preparing another scan, restart normally once. HearthAV bases a new scan on the running standard boot entry. The saved report stays available across restarts.

![Ar Lorg Dóchais offline scan controls with an example system volume](../images/HearthAV-Offline-scan.png)

The [saved report from the earlier Pop!_OS VM test](../images/HearthAV-Offline.png) shows the previous interface.

## Read the result

**Matches** indicate possible threats. **Review** lists other findings. Keep flagged files closed. **Coverage gaps** include unreadable files, size limits, or definitions older than 72 hours. The report retains totals and up to 256 prioritized details per category. A scan can have both findings and gaps. A stopped, failed, skipped or unreadable scan gives no all-clear.

**Distribution indicators** lists heuristic findings that also occur on the pinned Debian-family reference image (currently the [System76 Pop!_OS 22.04 installation image](https://system76.com/download-pop/)). The companion indexes exact paths under `/usr`, `/var/lib/apt/lists`, `/var/lib/dpkg/info` and [selected installation files](../../boot_rescue/offline_boot/build_reference.py). Each entry records the SHA-256, mode and complete list of review reasons. Only root-owned, single-link files with no extended attributes, set-ID bits or group/other write access qualify. Signatures and static checks run before comparison. An extra reason, a signature match, an inspection error or a protected path keeps a file in the ordinary results. Coverage gaps remain visible. Identical software can still be vulnerable or misused. Other Debian-family releases remain scannable and simply match fewer baseline entries.

**HearthAV build files** separates expected signals in the scanner’s own rules and programs. The companion records hashes and static review reasons at build time. It selects exact paths in the root-owned runtime and the requesting account’s desktop installation under `/home`. Builds with `--core` can also recognize the matching root-owned `hearthd` and `hearth-scan-worker` programs. Each file must match the expected owner and group, mode (`0644` for sources or `0755` for those two programs), one link, no extended attributes, SHA-256 and complete list of reasons. A limit, error, match or unexpected reason keeps the observations in the ordinary groups. There is no directory-wide exception.

The JSON fields `reference` and `first_reference` hold the distribution count and details. The corresponding source fields are `sources` and `first_sources`. Each recognized indicator retains the path, reason and digest. Add `reviews`, `reference` and `sources` to compare raw heuristic totals. A different distribution or a package update may match fewer baseline entries.

If the scanner stops after inspection begins, **partial results** preserve the findings it received up to that point. Run a new scan for the remaining files. The viewer uses Linux paths. In the JSON report the first `root/` identifies the volume, so `root/root/test.txt` corresponds to `/root/test.txt`.

The host saves the latest attempt at `/var/lib/hearthav-offline/<uid>/latest.json` with mode `0400` for the requesting account. Exported copies use mode `0600`. Paths can expose private information from other accounts. Treat all filenames and detection strings as untrusted. The displayed SHA-256 identifies the exact bytes of this copy. The report is unsigned and its owner can change it.

## Startup and recovery

The helper builds a private initramfs and asks [systemctl for a one-time entry](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html#--boot-loader-entry=). The [local-premount script](https://manpages.debian.org/bookworm/initramfs-tools-core/initramfs-tools.7.en.html#Subdirectories) runs the scanner with private mount and network namespaces. The scanner writes a request-bound JSON result to `/run/hearthav-offline/result.json` in memory. The normal OS must start to persist the result. A power loss before the return service runs can lose that report.

If startup fails, select the usual Linux entry in the boot menu. The return service records a skipped attempt when it receives no valid result. It saves the report before deleting the matching temporary files `/boot/efi/loader/entries/hearthav-offline.conf` and `/boot/efi/EFI/hearthav-offline.img`. If the files have changed or the EFI partition is unavailable, an administrator should inspect `systemctl status hearthav-offline.service` and `journalctl -u hearthav-offline.service -b`. Resolve the cause before retrying. Avoid manually removing an unfamiliar entry.

To uninstall, complete or discard the preparation first. Save any report you need, then run `sudo apt remove hearthav-offline`. The desktop installer manages the desktop separately. Locally saved reports remain on disk.

## Build and test without installing

From this directory, use the [unified build prerequisites](UNIFIED.md#build-and-check-without-installing), a C compiler, libclamav-dev and dpkg-deb. The optional audio rebuild needs NumPy and SciPy. It renders the two banks from their scores as 22,050 Hz stereo 16-bit PCM without sampled instruments.

~~~sh
work=$(mktemp -d)
python3 -B sound_design/render.py
python3 -IB packaging/build-core.py --unified "$work/core"
python3 -IB packaging/build-setup.py --core "$work/core" "$work/HearthAV-Setup.run"
python3 -IB packaging/build-offline.py --core "$work/core" "$work/HearthAV-Offline-amd64.deb"
python3 -B -m unittest test_alloy test_recovery test_offline_parallel test_archive_stores
~~~

The optional index check uses the original Pop!_OS 22.04 LTS NVIDIA disc, 7-Zip and squashfs-tools. Run `python3 -IB offline_boot/build_reference.py --check /path/to/disc.iso` as an ordinary user. It verifies the pinned SHA-256 before extraction, needs temporary space for the disc and expanded files, and runs the standard static checks over the distribution trees. Omitting `--check` rebuilds the index. No reference data is taken from the scanned volume.

The [QEMU smoke test](../../boot_rescue/offline_boot/test-vm.sh) takes the companion, a readable kernel image and its matching kernel release. It needs local definitions, initramfs-tools, BusyBox, cpio, sfdisk, e2fsprogs, QEMU and a kernel with built-in virtio-blk, device mapper, ext4 and serial console support.

~~~sh
bash offline_boot/test-vm.sh "$work/HearthAV-Offline-amd64.deb" "/boot/vmlinuz-$(uname -r)" "$(uname -r)"
~~~

The test uses a private guest with a read-only, one-file ext4 partition, a direct kernel boot and a simulated EFI directory in memory. It checks the saved bytes, permissions, cleanup and disk hash. The [encrypted Pop!_OS VM test](../archive/vm-tests/VM-OFFLINE.md) covers the desktop, PolicyKit, firmware selection, unlock, startup scan and return to the installed OS.
