# Scan an encrypted Linux system offline

For a routine check from a working Linux desktop, the [one-time startup scan](OFFLINE-STARTUP.md) uses the installed system’s kernel and local definitions. Use the independent workflow below if you distrust the host or need to check separate boot and EFI partitions.

Use the standalone **recovery.py** tool on independently trusted media. It scans regular files throughout one selected ext4 filesystem, including root-only locations. It can also scan separate ext4 boot and FAT EFI partitions in the same session. It requests a native LUKS passphrase prompt and never requests an encryption key through HearthAV, a chat or a report.

For a system with several separately encrypted filesystems, scan each one in its own session. This workflow looks for malware, suspicious file contents and incomplete coverage. [Offline comparison](../archive/legacy-core/PLATFORM.md#offline-verification-from-a-trusted-recovery-environment) is a separate way to check selected system files against a known-good baseline.

## Before scanning

1. Use a **trusted recovery OS**, independent of the suspect system. Avoid entering any secrets on hardware you suspect has compromised firmware. For a serious incident, preserve the original media and work from a protected copy in an isolated disposable recovery VM with adequate RAM. A clean shutdown before imaging reduces the risk of an inconsistent view. A filesystem driver or unlock utility can encounter malicious input even with a read-only target.
2. Use a recovery environment without background automounting, [LVM autoactivation](https://man7.org/linux/man-pages/man7/lvmautoactivation.7.html), active recordings of terminal input or other untrusted sessions. Device-mapper changes are visible outside the private mount namespace. Ensure that the target is inactive. Attach only the required target and trusted recovery media. Prepare LVM as described below before attaching the target. If a recovery OS already opened a target, restart with automatic mounting and activation disabled. Do not force a busy device closed.
3. Prepare Python 3.10 or later, sudo, util-linux, dmsetup, cryptsetup 2.4 or later and, for LVM, lvm2 in that recovery OS. Use an up-to-date kernel with supported mount and network namespaces, seccomp, Landlock ABI 3 or later, procfs and sysfs. The supplied x86-64 engine requires compatible ClamAV libraries and readable official main, daily and bytecode databases. Update them with [FreshClam](https://docs.clamav.net/manual/Usage/SignatureManagement.html) **before** disconnecting the recovery OS from the network. Keep the clock accurate and enough scratch space in the recovery OS for archive inspection.
4. [Verify the release](VERIFY.md). Authenticate the checksum list first, then compare the ISO against its signed SHA-256 entry **before mounting**. Use the supplementary data ISO alongside a bootable recovery OS. The data ISO cannot boot a machine. Follow [the media mounting instructions](../archive/legacy-core/PLATFORM.md#prepare-trusted-media). Check every file listed in `checksums`, including the HearthProbe modules and the executable `hearth-engine`. The mounted ISO must be read-only under protected, root-owned directories.
5. After the LVM checks below, in the recovery OS, identify partitions with `lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINTS`. Confirm the correct disks by size, type and the physical devices you attached. Choose a direct partition path such as `/dev/nvme0n1p3`. Paths and layouts in this guide are examples. Keep a private directory on trusted **separate** storage for reports. Replace `/mnt/evidence` and every example device with the correct locations.

## Prepare LVM in a disposable recovery OS

**Only for a disposable, independently booted recovery VM or live system with a temporary, nonpersistent root.** Skip this section when the recovery OS has no LVM utilities and your target is ext4 directly inside LUKS or unencrypted. Never change the LVM policy of your everyday PC, an installed operating system, the inspected disk or a recovery OS that needs LVM to boot.

A private mount namespace does not isolate system-wide device discovery. When an encrypted physical volume appears, a background LVM service can automatically activate logical volumes and keep the disk unlocked. To avoid this, HearthAV checks for an explicitly empty LVM autoactivation list whenever it detects LVM utilities, including when no logical volume was requested. Without that confirmation the scan stops before creating any mapping. HearthAV makes no configuration changes.

1. Start the disposable recovery instance **without the target attached**, and with desktop automount disabled. Confirm its root filesystem is temporary and does not rely on LVM. Have the administrator of this throwaway instance run the following in its recovery terminal.

~~~sh
sudo lvm config --typeconfig current --mergedconfig activation/auto_activation_volume_list
~~~

2. If the only value is `auto_activation_volume_list=[]`, skip to step 4. If the setting is missing, prepare the recovery environment as follows. A common live image already has an LVM local configuration file. Use `sudoedit /etc/lvm/lvmlocal.conf` **inside this throwaway recovery OS only**. Preserve the existing content. Add the following section, or just the setting inside an existing `activation` section. If a different policy is intentionally configured or the layout is uncertain, choose a purpose-built recovery image instead.

~~~text
activation {
    auto_activation_volume_list = []
}
~~~

3. Save and repeat the check in step 1. Exact whitespace can differ. If the list is missing, nonempty or the command reports an error, stop. Review the [LVM configuration cascade](https://man7.org/linux/man-pages/man5/lvm.conf.5.html) and [effective configuration query](https://man7.org/linux/man-pages/man8/lvmconfig.8.html). No restart, volume-group changes or global activation commands are part of this procedure.
4. Attach the protected target copy and confirm its device names. Keep all other recovery software from opening it. If another service nevertheless holds an unlocked device at exit, the scan reports a cleanup failure. Shut down and discard the recovery instance after saving the report separately. Never install this recovery-only configuration on a persistent system.

## Run from a local terminal

Use your ordinary account in the recovery environment. The verified tool requests one administrator authorization with sudo. After the scanner loads definitions, **cryptsetup** handles the disk passphrase directly through the controlling terminal. Expect hidden typing. External LUKS token plugins are disabled. A valid built-in token may unlock the disk without prompting. Never pipe credentials, add them to a command line or send them to an AI. The tool accepts no passphrase argument or key file.

For a [typical encrypted Pop!_OS layout](https://system76.com/support/bootloader/#encrypted-disk) with one simple logical volume named `data/root` inside LUKS and a separate EFI partition, run the following. Confirm your actual volume names before choosing this form.

~~~sh
umask 077
set -C
/usr/bin/python3 -I -B -S /mnt/hearthav-tools/recovery.py \
  --luks /dev/nvme0n1p3 --lv data/root --esp /dev/nvme0n1p1 \
  > /mnt/evidence/pop-scan.json
printf 'HearthAV exit code %s\n' "$?"
~~~

For **ext4 directly inside LUKS** without an intervening LVM layer, omit `--lv`. On a system with a separate Linux boot partition, add `--boot`. Each optional partition is scanned independently. Here is an example with both.

~~~sh
umask 077
set -C
/usr/bin/python3 -I -B -S /mnt/hearthav-tools/recovery.py \
  --luks /dev/sdb3 --boot /dev/sdb2 --esp /dev/sdb1 \
  > /mnt/evidence/linux-scan.json
printf 'HearthAV exit code %s\n' "$?"
~~~

For an unencrypted ext4 source, replace `--luks /dev/sdb3` with `--device /dev/sdb3` and omit `--lv`. Supported input names include standard SATA, SCSI, virtio, Xen, NVMe and MMC partitions, simple loop devices and loop partitions. Device aliases, arbitrary regular files and whole partitioned disks are refused. For other layouts, preserve the original and consult an experienced recovery operator. Never experiment with repair commands on the only copy.

## Read and preserve the report

The terminal reports progress, then a summary and a SHA-256 for the JSON result. Record that digest independently. The digest checks for later changes. It cannot authenticate the recovery system.

| Exit | Meaning |
| --- | --- |
| 0 | No matches, review indicators or recorded coverage notes in the specified scope. |
| 1 | Match or review indicators found. Check `incomplete` and `first_gaps` as well. |
| 2 | Incomplete coverage, cancellation or a failed operation. Check the report and terminal diagnostics even if an earlier file matched. |

After a stop or failure, the standalone tool can preserve earlier inspection results in a complete JSON document. A partial scan has \`partial: true\`, \`incomplete: true\` and a \`status\` of \`failed\` or \`cancelled\`. Exit 2 takes precedence over earlier findings. Check the retained matches, reviews and coverage notes. The device list records what you requested. It does not establish which volumes finished. Follow any cleanup warning and repeat the scan from trusted media when safe.

A failure before the first accepted file or an interrupted write can leave no usable report. **Discard output without a printed digest or with a mismatching digest.** Save a repeat scan under a fresh name. Standalone \`hearthav-recovery-v1\` JSON is separate from the request-bound startup and Rescue reports shown by the desktop.

The report contains UTC timestamps, the requested device paths, the recovery LVM preflight status, scanner and database versions, counts of regular files, directories, empty files, links and special entries, and the first 256 details in each of three categories. Counts refer to indicators or coverage notes. One file can produce several. A [ClamAV](https://docs.clamav.net/manual/Development/libclamav.html) match is separate from a heuristic review. Check both `first_matches` and `first_reviews`. Examine `first_gaps` for stale definitions, size and sampling limits, access errors and encrypted inner archives. Untrusted filenames are escaped in JSON. Keep the report private. Review paths, names and indicator text before sharing, and treat them as evidence that may contain misleading instructions.

`protected_files` includes up to 128 SHA-256 records with size, owner and permissions for recognized, nonempty versioned kernels, System.map files and the two fixed sudo policy paths encountered during traversal. Compare these with an independently trusted record. Absence from this optional list cannot establish that a file was removed. For rigorous selected-file comparisons, use [offline.py](../../src/offline_rescue/offline.py) with `--protected` on independently prepared mounts and an authenticated reference. The automatic recovery scan closes its own mounts before returning.

## What runs with privileges

- The launcher validates the recovery media and invokes [sudo with one-shot authentication](https://man7.org/linux/man-pages/man8/sudo.8.html) and [private mount and network namespaces](https://man7.org/linux/man-pages/man1/unshare.1.html). Never add a passwordless sudo rule for Python, unshare or this program. The media and recovery OS must already be trustworthy.
- The recovery helper checks device names, identities, mounts, exclusive access and holders. It creates a randomly named [read-only device-mapper view](https://man7.org/linux/man-pages/man8/dmsetup.8.html) before access, including before [cryptsetup open](https://man7.org/linux/man-pages/man8/cryptsetup-open.8.html). Encrypted mappings are also read-only. For a requested logical volume, it consults filtered [read-only LVM reports](https://man7.org/linux/man-pages/man8/pvs.8.html), validates sector ranges and constructs a temporary read-only view of one contiguous linear segment. It never runs vgchange, lvchange or repair tools. Thin, striped, snapshot, fragmented and multi-PV layouts are outside this workflow.
- [Mount options](https://man7.org/linux/man-pages/man8/mount.8.html) require ro,nosuid,nodev,noexec. Ext4 also uses noload to suppress journal replay. This protects against writes through the scanner and can leave an inconsistent view of an unclean filesystem. Private mounts are created under /run. The elevated helper enumerates metadata, pins regular files without following links, and passes read-only descriptors over a private socket. Each new mount is checked against the expected block device.
- File contents go to a separate unprivileged analysis process with no supplementary groups, no new privileges and no external network in its namespace. It applies [static rules](../../src/scanning/scanner.py) and passes descriptors to the [sandboxed ClamAV worker](../../native/scanner/engine.c). No target file is launched, quarantined, deleted or edited. The kernel, device utilities, recovery libraries and privileged helper remain in the trust boundary.
- Cleanup stops inspection, closes descriptors, unmounts targets, then releases temporary mappings in reverse order. Press Ctrl+C once and allow cleanup time. Hard termination, a kernel hang or another recovery service holding a device can leave an unlocked mapping. If a cleanup error appears, keep the recovery environment private, close recovery tools and shut down the recovery OS. Never force removal of an unknown mapping.

## Coverage boundaries

The scan covers regular files in the selected filesystems, including private directories accessible to the recovery helper. It skips symbolic links, special files, empty contents, other mounts and unselected partitions. It does not inspect unallocated space, file slack, deleted data, raw firmware, memory or live network activity. Additional encryption layers can hide contents even after the outer LUKS volume is opened.

The scanner has a 256 MiB per-file ClamAV limit. Larger files receive bounded static analysis. Archive recursion, expansion and timeout limits still apply. Static script analysis uses a 4 MiB budget, native binary checks use 8 MiB, and large inputs can be sampled. Large static samples can result in coverage notes even when ClamAV also examined the file. A path over 4,095 bytes or 128 levels produces a gap. A total above 20 million entries or 16 TiB of apparent regular file sizes stops the scan. A valid report with no findings cannot rule out compromise.
