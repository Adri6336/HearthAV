# Reviewing privileged access and boot integrity

HearthAV 2.2.1 watches for signs that a privileged account, boot component or kernel setting changed. A change can be entirely legitimate. No combination of these local checks can certify a machine as clean. A compromised kernel can falsify both module listings and file contents. Compromised firmware can report an expected version.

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

About once a minute the guard checks selected executables and boot artifacts, including kernel and initramfs names, the dynamic loader, PAM, sudo, systemd and diagnostic utilities. See `CORE` and `BOOT_CONFIG` in [guard.py](guard.py). It tracks metadata and hashes, reuses unchanged readable file hashes and clears the cache roughly hourly or on restart. Each pass is limited to 512 boot directory entries, 384 MiB per file and a 1 GiB file budget. If a protected file is unreadable, the journal identifies the reduced coverage. The live service leaves the EFI volume to offline inspection.

The private checkpoint holds the most recent observation. Only changes after that baseline are meaningful for comparisons. The local journal keeps up to 32 file details per survey and a total count. Current signals and the latest critical change remain accessible through the [audit API](AUDIT.md). No alert automatically rewrites the machine, loads a module, grants extra privileges or changes boot policy. A privileged actor can replace the baseline or silence a local reporter. Keep protected copies elsewhere.

## Offline verification from a trusted recovery environment

The standalone [offline.py](offline.py) ships in the release archive. The system package leaves it off the monitored machine. Use a verified copy of the release and a trusted Python 3.10 or later runtime booted independently of the inspected OS. If firmware compromise is credible, use a separate trusted machine. The commands below assume an ordinary recovery account and two separate, read-only volumes already available at /mnt/system and /mnt/esp. The second volume is the EFI system volume. Use protected forensic copies if you need to preserve evidence. Do not boot a suspect installation to establish its own baseline.

1. **Create a reference on a known-good system.** Store the output on protected media outside both inspected volumes. Use a fresh filename each time. Keep the printed SHA-256 in an independent trusted record, away from the manifest and inspected device. The manifest has local paths and digests, so keep it private.

~~~sh
umask 077
python3 -I -B -S offline.py collect --root /mnt/system --esp /mnt/esp > /mnt/evidence/baseline.json
~~~

2. **Inspect coverage before relying on the reference.** An incomplete collection can still produce a usable manifest. If there was a fatal error or no printed digest, discard that incomplete output. Check the local gap list with a trusted viewer. Preserve a previous reference when authorizing an update. A reference created after suspected compromise cannot establish prior integrity.

3. **Compare after a change or incident.** Use the same trusted recovery environment and mount options. Supply the original independent hash in place of the placeholder. The tool verifies the manifest before inspecting the target. It outputs local JSON with the change count, up to 128 differences and both coverage lists. Treat paths as untrusted evidence.

~~~sh
python3 -I -B -S offline.py check --root /mnt/system --esp /mnt/esp \
  --sha256 INDEPENDENTLY_RECORDED_SHA256 < /mnt/evidence/baseline.json
~~~

| Exit | Interpretation |
| --- | --- |
| 0 | Collection completed without recorded gaps, or comparison found no differences in the selected scope and no recorded gaps. |
| 1 | Comparison detected changes. Check `incomplete` as well, since changes take precedence. |
| 2 | The result is incomplete or the operation failed. Inspect stderr and the gap lists. An incorrect digest stops comparison. |

The tool surveys selected Linux paths listed in `ROOTS` and `FILES`, including boot files, installed kernel modules, OS firmware blobs, privileged tools, systemd, PAM and startup configuration. It also checks the separate EFI tree, except the changing loader random seed. It records link text by digest, never follows links within a survey, skips special files with a gap and reads regular files through pinned descriptors. Fingerprints include mode and ownership, and Linux file capabilities where available. Stable mount options matter for FAT ownership and permissions.

The reader refuses root execution, the running root filesystem, writable mounts and two paths on the same device. Limits include 90,000 entries, 16 GiB of file reads, 512 MiB per file and a 24 MiB manifest. Separate Linux submounts and permissions can reduce coverage. Root-only files can yield metadata alone. An unchanged partial survey cannot clear a machine. This comparison does not authenticate the first baseline, inspect physical firmware flash, provide measured boot or validate the chain of trust from hardware.
