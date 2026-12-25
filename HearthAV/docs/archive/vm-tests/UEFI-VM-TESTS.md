# HearthAV 2.2.1 on Pop!_OS with virtual UEFI

**Follow-up.** The [protected reader test](OFFLINE-VM-TESTS.md) repeated the offline check and fully hashed the six files listed as gaps in this earlier run. Live service privileges have stayed the same.

**16 December 2026 UTC.** All 91 automated tests passed in the Pop!_OS guest. A separate recovery VM detected the single added EFI file on a copy of the test volume. An ordinary reboot produced no new critical event. Changing the virtual BIOS version produced an alert naming exactly that field.

![Pop!_OS guest desktop with the critical GNOME notification, current status and the guard journal showing a BIOS version change](../../images/UEFI-alert.jpg)

The screenshot is from the virtual machine. “Boot guard healthy” describes the service. The separate system change remains visible in the status and journal. See [interpretation and offline verification](../legacy-core/PLATFORM.md), [audit API](../../guides/AUDIT.md) and [security boundaries](../../guides/SECURITY.md).

## Environment

The disposable installation used the [System76 Pop!_OS 22.04 Intel/AMD ISO, build 58](https://iso.pop-os.org/22.04/amd64/intel/58/pop-os_22.04_amd64_intel_58.iso), verified SHA-256 `4e1c5e391062c79dc611ce383c2a709fecac36798ebd81444a734fd41252608e`. An isolated helper unpacked the distribution onto a 38 GiB virtual ext4 disk, removed live-installer packages, configured matching APT packages and populated a separate 1 GiB virtual FAT volume. The test VM booted through OVMF UEFI 2.70 and systemd-boot using the EFI fallback loader. The FAT volume was a whole virtual disk. Bootctl could report the active firmware and loader but could not identify it as a GPT partition.

| Component | Tested setup |
| --- | --- |
| Desktop | Pop!_OS 22.04 amd64, GNOME Shell 42.9, X11, GDM automatic login, new test account with password-authenticated sudo |
| Kernel and services | 7.2.15-76070215-generic, Landlock ABI 10, systemd 249.11-0ubuntu3.22pop0~1795121292~22.04~c6fec26 |
| Platform | QEMU/KVM, six virtual CPUs, 9 GiB RAM, virtual graphics, Secure Boot disabled, setup mode enabled, no virtual TPM |
| Antivirus | ClamAV 1.5.5, daily version 28212, 3,628,210 loaded signatures |
| Released package | hearthav_2.2.1_amd64.deb, SHA-256 `871d9bb583b9f0097b7f3c9dfd304afd6c3c0551b9635e73c25bd0eb5361dfd8` |
| Installed inventory | SHA-256 `03084a84ff39320b41354fb7d619f0bef3d106efb91d86d99af8644f2a09db1a` |

The guest had no network adapter, shared host folders or physical device passthrough. Only distribution packages, project files and public ClamAV database and signature files were staged. Online downloads were exercised in the [earlier Pop!_OS run](POP-VM-TESTS.md). The guard ran under hearthav-verify with NoNewPrivileges enabled and no capabilities. Physical hardware, proprietary drivers, encrypted boot and the user's desktop state were outside the test.

## Findings and corrections

- An early kernel probe treated the global sysfs compression attribute as a module directory. It now skips non-directory entries. A regression fixture covers this. The settled guest reported 74 modules in each view and no discrepancy.
- The initial 2.2.0 candidate failed to launch after upgrading 2.1.1 because of an indentation error in the extensionless launcher. The guard recorded the inactive monitor. The installer health wait was stopped. The corrected 2.2.1 launcher started successfully and the updated validator now checks the Python syntax of the expected package payload before sudo. The broken build is excluded from the release.
- The 2.2.1 installer returned zero. The guard preserved the earlier activity checkpoint and reported recovery. The guest and workspace built identical package bytes. Installed verification and the distribution package audit reported no discrepancies. The scanner passed clean text, EICAR and ZIP containing EICAR.

## Installed tests

| Test | Observed result |
| --- | --- |
| Live baseline | 28 tracked files. Two protected kernel images and two System.map files were metadata-only. Four EFI key variables were unavailable and EFI files were explicitly reserved for offline review. |
| Benign system changes | Added inert text under /boot with a monitored configuration filename and in /etc/initramfs-tools at 04:39:25. At 04:40:22 the guard logged separate file and configuration changes. Both critical notifications reached the guest desktop session at 04:40:32. The inventory grew to 29 files. |
| Ordinary reboot | Automatic startup passed. After the startup check, the scanner and independent guard verified activity through sequence 12. The previous file change stayed visible. No fresh critical alarm was emitted. |
| Virtual firmware change | Changed the virtual SMBIOS version string from 0.0.0 to HAV-TEST-2. At 04:43:19 the guard recorded `firmware_state_changed`, field `bios_version`, zero file changes. GNOME received a critical request at 04:43:30 with urgency 2 and timeout 0. The audit API returned the same field without exposing its raw value. |
| Repeated boot and reinstallation | The runner terminated the VM after the firmware test. Booting the same disk again with the same version retained the incident without repeating it. Removal and reinstallation both returned zero. FreshClam remained active, the history verified through sequence 23, no units failed, and the guest was powered off cleanly. |

## Independent disk test

A separate VM used a fresh recovery runtime and a kernel from the distribution package. The test system was powered off. Its Linux disk, its EFI disk and a modified EFI copy were attached read-only. The checker ran as UID 1000. The test baseline was used only to exercise comparison logic.

- The survey recorded 24,866 entries, including 16,182 module-tree entries, 5,372 OS firmware-tree entries and 12 EFI entries. Counts include directories and links.
- A mismatched baseline SHA-256 was rejected before comparison. Comparing the same volumes reported zero differences and exit 2, correctly indicating incomplete coverage. The four root-only boot files, sudoers and its directory README could only be checked by metadata.
- The comparison with the modified copy returned exit 1, exactly one addition at `esp/EFI/BOOT/hearthav-check.txt`, and retained the incomplete-coverage flag. No executable, firmware image or boot variable was changed by the fixture.

## Automated coverage and limits

The guest ran tests.py (13), test_audit.py (12), test_decisions.py (10), test_security.py (27), test_resilience.py (15) and test_platform.py (14). Synthetic cases covered transient and persistent module discrepancies, kernel taints, extra UID 0 accounts, policy changes, malformed or changed EFI data, lost visibility, cache invalidation, notification retries, bad launcher syntax, unsafe paths and offline comparisons.

No live malware or actual firmware implant was used. The BIOS test changed a value reported by the virtual machine. These results establish that the exercised alerts and comparisons work under the tested conditions. They do not measure detection rates for real rootkits or prove firmware authenticity. A privileged attacker could falsify live results, and an untrusted baseline weakens any offline comparison.
