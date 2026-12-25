# Reviewing privileged access and boot integrity

For a full filesystem scan of a LUKS or unencrypted target, use the [recovery scanner](../../guides/RECOVERY.md). The selected-file reference comparison below is a separate workflow.

HearthAV watches for signs that a privileged account, boot component or kernel setting changed. A change can be entirely legitimate. No combination of these local checks can certify a machine as clean. A compromised kernel can falsify both module listings and file contents. Compromised firmware can report an expected version.

## Review a live alert

Use a trusted terminal. If the installation itself is suspect, preserve evidence and use independent recovery media instead of launching the installed copy.

~~~sh
journalctl -u hearthav-guard.service -p crit --no-pager
journalctl -u hearthav-guard.service --since yesterday --no-pager
/usr/bin/hearthav status
/usr/bin/hearthav audit security
~~~

Read `guard.platform` even when the boot guard is healthy. Service health answers whether checks are running. The platform section records what they observed. Compare the event time and changed fields with authorized account changes, driver installations and OS or firmware updates. Check a second source such as package records kept elsewhere. Avoid entering credentials on a suspected compromised device. For a serious unexplained change, isolate the device from the network, preserve the journal and obtain incident-response help from another trusted system.

| Observation | What it means |
| --- | --- |
| `module_view_conflict` | At least one module repeatedly differed between the live module list and matching sysfs entries. This warrants investigation. Brief load and unload races are possible. |
| `unexpected_uid_zero` | The local password file did not contain exactly the expected single UID 0 account. Directory service identities are outside this check. |
| `forced_load`, `forced_unload` | The kernel reported a forced module operation. Other taint indicators such as `unsigned`, `proprietary`, `out_of_tree` and `live_patch` can come from normal software. See the [kernel taint reference](https://docs.kernel.org/admin-guide/tainted-kernels.html). |
| `kernel_policy_changed` | A selected policy value or its visibility changed. Check module loading, kexec, unprivileged BPF, ptrace and lockdown. Both stricter and looser settings can trigger review. |
| `privileged_files_changed` | Check `platform_file_changed` records for paths and old and new fingerprints. These combine file identity metadata and content hashes, or available metadata where content is inaccessible. |
| `firmware_state_changed` | Check the reported BIOS vendor, date and version, Secure Boot and setup mode, EFI boot order and referenced options, and key database fingerprints. A changed version string is a lead. HearthAV does not inspect flash contents. |
| `visibility_reduced` | A measurement previously available is now missing, or another file could only be partially checked. Look for a corresponding `platform_coverage` entry. |

### Scope and trust

The independent guard compares module sets about every 15 seconds. It also reads selected kernel settings, taint bits, local UID 0 account count and reported firmware data. The [EFI variable interface](https://docs.kernel.org/filesystems/efivarfs.html) includes four attribute bytes before the value. Unavailable or malformed readings are gaps. The guard never writes firmware variables. [System76 installation guidance](https://system76.com/support/install-pop/) calls for Secure Boot to be disabled during installation. A first observation of disabled Secure Boot alone triggers no alarm.

About once a minute the guard checks selected executables and boot artifacts, including kernel and initramfs names, the dynamic loader, PAM, sudo, systemd and diagnostic utilities. See `CORE` and `BOOT_CONFIG` in [guard.py](../../../src/audit_policy/guard.py). It tracks metadata and hashes, reuses unchanged readable file hashes and clears the cache roughly hourly or on restart. Each pass is limited to 512 boot directory entries, 384 MiB per file and a 1 GiB file budget. If a protected file is unreadable, the journal identifies the reduced coverage. The live service leaves the EFI volume to offline inspection.

The private checkpoint holds the most recent observation. Only changes after that baseline are meaningful for comparisons. The local journal keeps up to 32 file details per survey and a total count. Current signals and the latest critical change remain accessible through the [audit API](../../guides/AUDIT.md). No alert automatically rewrites the machine, loads a module, grants extra privileges or changes boot policy. A privileged actor can replace the baseline or silence a local reporter. Keep protected copies elsewhere.

## Offline verification from a trusted recovery environment

The [standalone verifier](../../../src/offline_rescue/offline.py) compares selected Linux and EFI files against a known-good reference. **Use `--protected` on both collection and comparison** to read the full contents of versioned kernel images, System.map files, `/etc/sudoers` and `/etc/sudoers.d/README`. On the [Pop!_OS test volumes](../vm-tests/OFFLINE-VM-TESTS.md) this covered all six files previously readable only as metadata. No HearthAV installation or permission changes on the inspected disk are needed.

### Prepare trusted media

1. Boot an independent, updated recovery OS with an ordinary account and a trusted terminal. Use separate trusted hardware if firmware compromise is plausible. Never boot suspect media to create a reference. For incident work, preserve the originals and use protected copies.
2. The examples assume the **root of a separate ext4 volume** at `/mnt/system`, with its own `/boot`, mounted `ro,noload,nosuid,nodev,noexec`. The EFI system volume is separately mounted at `/mnt/esp` with `ro,nosuid,nodev,noexec`. Keep FAT ownership and mount options consistent. Use an offline, cleanly unmounted image. The [ext4 mount documentation](https://www.kernel.org/doc/html/latest/admin-guide/ext4.html) explains why read-only mounts need `noload` to prevent journal writes and why an unclean image may show an inconsistent view. Keep both volumes read-only throughout the scan. The verifier does no mounting.
3. Use a private, writable destination on separate trusted storage at `/mnt/evidence`. Use fresh file names to preserve previous references. Keep manifests private. They include file paths, hashes and coverage information.
4. Use the supplementary **HearthAV-offline-tools-x86_64.iso** from the release alongside your recovery OS. It is a data image, so it cannot boot a machine. The tested recovery system provided Python 3.10, sudo, glibc and libcrypto.so.3 (`libssl3`). Verify the ISO digest against an independently trusted copy of the release checksum before mounting it. Keep the verified ISO on trusted, write-protected storage. A checksum from the same untrusted download alone cannot establish authenticity.

For a verified ISO file on trusted recovery media, run these commands **only in the recovery environment**. Substitute its actual path. Skip the mount commands if you have already attached and mounted the image read-only at this location. Use a root-owned, protected mount point with protected parents.

~~~sh
sudo mkdir -p /mnt/hearthav-tools
sudo mount -t iso9660 -o loop,ro,nosuid,nodev,exec /path/to/HearthAV-offline-tools-x86_64.iso /mnt/hearthav-tools
(cd /mnt/hearthav-tools && sha256sum -c checksums)
~~~

Stop on any error. Run the Python verifier as your ordinary recovery user. It uses sudo only for the [restricted reader](../../../native/offline/offline-reader.c) on the verified image. Type any password at the recovery terminal. Never run the verifier itself under sudo, grant the reader setuid or make protected files world-readable. The [security review](../../guides/SECURITY.md#offline-reader) describes the privilege boundary.

### Separate Linux boot volume

If /boot is a separate partition, provide it as a distinct read-only mount with `--boot /mnt/linux-boot` on both commands below. This is separate from `--esp`. For protected mode use another ext4 root mounted with the same restrictions as the system volume. Do not mount it inside the system tree. The helper checks the additional device, root inode and file identities. The JSON reference records this layout. Checking it without the boot argument fails. Preserve reported gaps such as unreadable lost+found directories. Never change permissions to obtain a clean result.

Version 3 runs the reader with [sudo -k and a command](https://man7.org/linux/man-pages/man8/sudo.8.html). This ignores a prior timestamp and avoids refreshing the credential cache. Authentication may be requested on each run.

### Create a protected reference

Use media known to be clean. Keep the SHA-256 printed on the terminal in an independent, trusted record away from the manifest and the inspected device. Review the exit status and `gaps` before trusting a collection. Discard failed output without a printed digest.

~~~sh
umask 077
set -C
/usr/bin/python3 -I -B -S /mnt/hearthav-tools/offline.py collect --protected \
  --root /mnt/system --esp /mnt/esp > /mnt/evidence/baseline.json
~~~

The shell option `set -C` prevents accidental replacement of existing regular files through redirection. Each entry in `protected_files` identifies a fully read file by path and records its byte count and SHA-256. Check that the expected kernels and both sudo files appear. The versioned paths vary with the installation.

### Compare later

Use the same verified tools, trusted recovery environment and mount options. Replace the placeholder with the original, independently recorded SHA-256. The verifier authenticates the supplied bytes against that digest before opening the volumes or requesting sudo.

~~~sh
/usr/bin/python3 -I -B -S /mnt/hearthav-tools/offline.py check --protected \
  --root /mnt/system --esp /mnt/esp \
  --sha256 INDEPENDENTLY_RECORDED_SHA256 < /mnt/evidence/baseline.json
~~~

| Exit | How to interpret the result |
| --- | --- |
| 0 | Collection recorded no gaps, or the comparison found no differences or recorded gaps within scope. |
| 1 | Changes were found. Check `incomplete` as well, since changes take precedence. |
| 2 | The result is incomplete or the operation failed. Check stderr and both lists of gaps. |

Comparison JSON includes the total change count, the first 128 differences and both coverage lists. Treat paths as untrusted input. `protected_content_changes` lists protected files hashed on both sides whose actual content digests differ. Review the general `first_changes` list for ownership, mode and capability changes, additions and removals. Legitimate system updates can change these files. Review a change before keeping a new reference.

**If your reference predates protected mode**, the verifier can still read it. Entries previously listed as gaps and now fully read appear under `newly_verified`. They remain unverified against the past. A comparison with only these gaps returns 2. Collect a fresh trusted reference for future full comparisons. Preserve the old reference. Creating a new one from a suspect system cannot establish prior integrity.

### Scope and limits

Omit `--protected` for the original, fully unprivileged workflow. This can leave root-only files as gaps. Protected baselines require protected mode. There is no silent fallback if authorization or a reader check fails. The recovery helper is absent from the live system package.

The verifier surveys the paths in `ROOTS` and `FILES`, including boot files, modules, OS firmware blobs, privileged tools, systemd, PAM and startup configuration. It checks the EFI tree except the changing loader random seed. It records link text by digest, avoids following target links, flags special files and reads regular files through pinned descriptors. Fingerprints include mode, ownership and Linux file capabilities where available.

The Python program rejects root execution, the running root filesystem, writable mounts and system and EFI paths on the same device. The survey is bounded to 90,000 entries, 16 GiB of content, 512 MiB per file and a 24 MiB manifest. Other restricted files, separate Linux submounts and unsupported layouts can reduce coverage. A gap-free result applies only to the selected paths. It cannot establish that a baseline was clean, detect every rootkit or inspect firmware flash.
