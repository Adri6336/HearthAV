# HearthAV 4.0.0 validation

**16 December 2026 UTC.** These are developer integration checks using harmless fixtures. The results describe observable behavior in disposable virtual machines. They provide no detection-rate estimate against unknown malware and no independent certification.

| Artifact | SHA-256 |
| --- | --- |
| hearthav_4.0.0_amd64.deb | `4fd1f2e37af7366c4772d64c68010d404d295b92ce175099160e117cb0e21821` |
| HearthAV-offline-tools-x86_64.iso | `0ec461f4fef1034a5bce0d79c4ef41325ec21ad82174ec04d4f38994eb572ed3` |

## Lab

QEMU/KVM ran [Pop!_OS 22.04 amd64 build 58](https://iso.pop-os.org/22.04/amd64/intel/58/pop-os_22.04_amd64_intel_58.iso), ISO SHA-256 `4e1c5e391062c79dc611ce383c2a709fecac36798ebd81444a734fd41252608e`. A preparation VM unpacked the official filesystem, removed live session components, applied distro packages, and created a lab-only account. Each test used a disposable overlay of the 36 GiB ext4 disk, six vCPUs and 9 GiB RAM. Kernel 7.2.15-76070215-generic booted directly in QEMU. There was no networking, host filesystem sharing or physical disk passthrough. No HearthAV installation was made on the host.

The system ran systemd, Python 3.10 and ClamAV 1.5.5 with the official 28212 database of 3,628,210 signatures and Landlock ABI 10. Definitions were staged before boot. An earlier [online signature test](POP-VM-TESTS.md) covers an older release. The 4.0 tests did not repeat online updating, UEFI operations, physical firmware checks or battery-life measurements. The guest GTK application ran on a private Xvfb display. The test exercises rendered desktop controls, without testing a complete GNOME login or physical notification delivery.

## Reproduce the checks

Use a disposable environment with working ClamAV libraries, fresh official definitions and a private temporary user. Start inside a verified release directory. Run the suite without sudo. Some tests use a real scanner and can take a minute. Integration checks below require separate disposable guests.

~~~sh
for test in tests.py test_*.py
do
    /usr/bin/python3 -IB "$test" || exit 1
done
./hearthav self-test
~~~

The 15 suites contain 202 tests. The 78 additions cover 24 inspection cases, 13 investigation cases, 10 browser and kernel reporting cases, 12 backup cases and 19 recovery cases. The other 124 cover core scanning, decisions, the audit API, hardening, resilience, recovery comparison, platform checks, learning and response. The [inspection guide](../../../INSPECTION.md) describes synthetic cost measurements. No malicious program was run.

## Findings during development

- A systemd 249 restriction prevented the shield from using openat2. The final template retains the hardened path lookup, drops both setup capabilities before readiness and uses a dedicated account. The optional unit omits the incompatible RestrictSUIDSGID setting.
- An early test found a second file during a scan limited to one explicit test folder. The browser watcher is now scoped to ordinary profile monitoring. The regression passed on retest with an inert browser manifest present.
- The original media checks rejected Pop!_OS mount utilities because they have a distribution-provided setuid bit. The recovery broker allows the specific protected system mount and umount tools in its already elevated phase. Media files still may not be setuid.
- In an early LUKS plus LVM run, background activation of the guest volume prevented cleanup. The program reported the failure, the source hash stayed unchanged and the throwaway guest was shut down. The final release refuses to open mappings unless a recovery OS with LVM explicitly disables autoactivation. The program never changes this setting. See [preparing a disposable recovery environment](../../../RECOVERY.md#prepare-lvm-in-a-disposable-recovery-os).
- Early test-harness attempts encountered guest preparation and sudo prompt errors. Preparation and authentication were corrected before rerunning the package. A later UI review improved coverage warnings and the wording for individual findings.

## Encrypted recovery

The final supplementary ISO was attached as read-only media. All six internal checksum entries passed in the guest. With the default guest LVM policy, the scanner exited 2 before creating any mapping. With automatic activation disabled in the disposable instance, each of two freshly created LUKS2 test images was opened from a terminal using the native cryptsetup password prompt. One held ext4 directly. The other held a single-PV LVM volume with one linear segment named data/root. No real disk key was supplied.

For both layouts, the scanner submitted eight files, reported the single expected EICAR match in a mode 0600 file inside a root-only directory, returned SHA-256 metadata for all six simulated protected files, and recorded zero gaps. Exit code 1 indicated a finding. Each encrypted source had the same digest before and after scanning. Device-mapper reported no remaining devices. A wrong-key test on a preliminary build also refused the unlock and left the source hash unchanged.

The filesystem fixtures were small. A full scan of a populated laptop remains untested. Larger files, unusual layouts and active hardware compromise remain outside these results. Read [coverage and cleanup limits](../../../RECOVERY.md#coverage-boundaries).

## Final package results

All **202 automated checks passed** in a fresh guest. The scanner self-test separately passed clean text, EICAR and a ZIP containing EICAR. The installed desktop and the test suites ran in separate disposable overlays. All user documents, browser fixtures and credentials in this exercise were synthetic.

| Check | Evidence in the guest |
| --- | --- |
| Installer | The normal-account wrapper verified the exact package digest above. Guest sudo authentication, installation, monitor and guard startup succeeded. The optional barrier was enabled explicitly after installation. |
| Kernel enforcement | Copies of the harmless system true program in Downloads and an existing subdirectory both returned shell exit 126 with operation denied. The original program outside the protected tree returned 0. After readiness the listener's effective, permitted, inheritable and ambient capability sets were empty. The bounding set retained only its two setup capabilities. NoNewPrivs was 1. |
| Protected changes | A harmless change under /etc/cron.d produced a system-configuration observation. The listener recorded two denials and three change events. Several kernel events can describe one change. |
| Coverage | A new subdirectory changed kernel coverage to degraded. After a controlled service restart, the number of marked directories rose from two to three and the reported gap cleared. |
| Browser and AI | An inert extension manifest requesting broad site access and cookie permission generated browser.permissions. The installed GTK window displayed the [overview](../../../HearthAV4-overview.png), [advanced controls](../../../HearthAV4-advanced.png) and [review queue](../../../HearthAV4-investigate.png). A separate isolated GTK check exercised keyboard navigation, focus changes and GUI export. The guest CLI wrote the [example report](../../../example-report/HearthAV-report.txt) and [AI instructions](../../../example-report/HearthAV-AI-instructions.txt) with mode 0600. The independent SHA-256 comparison of the pair passed. |
| Recovery copies | The installed preserve command copied a document to a separate ext4 loop filesystem, then checked it against the recorded digest. Copy and verification returned 0. An altered copy returned 2. No backup disk was attached to the host. |
| Boot | The same guest disk booted with a new boot ID. The shield, guard and monitor were active, the existing three directories were marked and direct execution remained denied. After initialization, the monitor and guard reported healthy. |
| Tamper | Changing browser.py from 0644 to 0600 produced an integrity alarm identifying the file. After restoring the original permissions, verification recovered. |
| Service outage and removal | Stopping the enabled shield produced shield_inactive in the independent guard. Explicitly disabling it restored direct execution of the harmless test program. The managed uninstaller returned 0 and the launcher was absent. |

The last two disposable guests were stopped at the hypervisor after their checks finished. Their shutdown commands waited for fresh guest authentication. The boot persistence check had already used a separate completed boot cycle.

The example report records an earlier directory coverage warning, the later refreshed barrier and visibility gaps on the live guest. A healthy service can still lack visibility. The test network was disconnected. TCP logic was exercised with synthetic records, without real traffic inspection. For threat modeling, see [detection scope](../../../INSPECTION.md), [kernel coverage](../legacy-core/SHIELD.md) and the [security review](../../../SECURITY.md).
