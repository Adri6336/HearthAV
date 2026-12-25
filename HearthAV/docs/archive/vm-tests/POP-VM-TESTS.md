# HearthAV 2.1.1 on Pop!_OS 22.04

**Result on 16 December 2026 UTC** — Installation, online updates, reboot, tamper alarms, rollback detection and automatic scanner recovery passed in a disposable KVM guest. All 77 automated tests passed there. This was a functional and defensive test by the implementer. It does not measure the probability of detecting a particular adversary.

[Security model and recovery](../../guides/SECURITY.md) · [Installation guide](../../../README.md) · [Audit API](../../guides/AUDIT.md) · [Bundle checksums (GitHub Releases)](https://github.com/Adri6336/HearthAV/releases)

![Pop!_OS guest showing the GNOME critical notification, the HearthAV integrity warning and two pairs of harmless test events](../../images/Pop-alert.jpg)

The screenshot shows a deliberate permission change to the installed launcher. The existing activity entries came from the separate, harmless process and startup checks below. The critical alert comes from the independent guard.

## How closely the VM matched

The guest used the filesystem from the [System76 Pop!_OS 22.04 amd64 ISO, Intel/AMD build 58](https://iso.pop-os.org/22.04/amd64/intel/58/pop-os_22.04_amd64_intel_58.iso). Its SHA-256 was `4e1c5e391062c79dc611ce383c2a709fecac36798ebd81444a734fd41252608e`. An offline helper VM unpacked the image onto an empty ext4 disk, removed live-installer packages and applied matching distribution packages. The helper was shut down before the Pop!_OS tests. The test disk booted its own installed kernel and initramfs directly in QEMU. GDM started a fresh Pop GNOME X11 desktop. The test account used password-authenticated sudo in the guest.

| Matched component | Version or setting checked |
| --- | --- |
| OS and session | Pop!_OS 22.04 LTS, amd64, Pop GNOME, X11 |
| Kernel | 7.2.15-76070215-generic, Landlock ABI 10 |
| systemd | 249.11-0ubuntu3.22pop0~1795121292~22.04~c6fec26 |
| GNOME Shell | 42.9-0ubuntu2.3pop0~1745963094~22.04~af56e4e |
| GDM | 42.0-1ubuntu7.22.04.4pop0~1727959198~22.04~6fe7e40 |
| pop-desktop | 2.0.0~1722298299~22.04~4746943 |
| pop-default-settings | 5.1.0~1780959311~22.04~2eb8983 |
| pop-session | 5.0.0~1662569841~22.04~1c78668 |
| ClamAV, FreshClam, libclamav12 | 1.5.5+dfsg-0ubuntu0.22.04.1 |

The VM used six virtual CPUs, 9 GiB RAM, a 40 GiB virtual disk, virtual graphics, outbound user-mode NAT and no forwarded ports or host folder shares. It did not copy personal files, keys, credentials, user configuration or the host's signature database. The desktop used automatic login. Physical drivers, firmware, secure boot, the bootloader, disk unlock, a login-unlocked home, existing user customizations and long-term performance remain outside this test. The earlier [Ubuntu tests](VM-TESTS.md) cover migration from a user installation separately.

## Online signatures

The guest began with an empty signature directory. The distribution [FreshClam service](https://docs.clamav.net/manual/Usage/SignatureManagement.html) contacted `database.clamav.net` starting at 04:08:08. The guest update log recorded these results.

| Download | Completed UTC | Version | Signatures in updater log |
| --- | --- | ---: | ---: |
| daily.cvd | 04:11:51 | 28212 | 355,834 |
| main.cvd | 04:11:56 | 63 | 3,287,027 |
| bytecode.cvd | 04:11:56 | 339 | 80 |

FreshClam reported all three current after reboot, including at 04:23:14 on the final build. The installed scanner independently reported ClamAV 1.5.5, daily 28212 and 3,628,210 loaded signatures. The engine count is its own measurement. Clean text passed. The scanner identified both the EICAR test file and its ZIP. No live malware was used.

**Issue fixed during testing.** Initial download took 228 seconds. Starting it inside the previous 180-second health window could time out before the databases arrived. The new installer validates the updater unit and starts the distribution daemon before staging HearthAV. It waits separately for up to ten minutes for all three files and daily freshness. After installation it still requires successful engine and service checks. The network download was real and preceded installation. Deterministic tests simulated a 230-second first download, timeout and stopped updater without repeatedly fetching the same databases. An actual new signature release while the monitor was running was not available during the test.

## Installation, rollback and notification results

- Installed the initial 2.1.0 candidate by the checksum-checked wrapper in the guest. Upgraded through the same wrapper to 2.1.1, then removed and reinstalled 2.1.1. The installer returned zero. Removal retained the test history and independent checkpoint and left FreshClam active. Guest and workspace package builds produced identical bytes. `dpkg --verify hearthav` reported no discrepancies.
- Final package SHA-256 was `00795c5e40fef5987fa76f6cf2de516ede7f1450f7732b66568b3e215ada55bc`. The installed inventory digest was `c9fbc4d04b9e8f1c977230644ff4cae5dc73684b2f743dc2dee2108025a4704b`.
- Restored an older, internally consistent SQLite backup at sequence 6 after the guard had accepted 20. The installed security API reported `checkpoint_mismatch`. After scanner restart the guard reported `activity_integrity` at priority 2 and kept sequence 20. Restoring the verified database with the writer stopped allowed the checkpoint to advance again. A regression test also confirms that disputed history cannot hide an approved finding in the active list or suppress its next scan.
- On the final reboot, systemd started the guard at 5.52 seconds, FreshClam at 5.69 seconds and the scanner at 5.77 seconds after kernel startup. The desktop relay started in GNOME. The guard ran as hearthav-verify and the monitor as the test desktop account. Both had empty capability bounding sets and NoNewPrivileges enabled. Boot checks finished with a verified history and no failed units.
- At 04:23:23 an inert text file was added under a test GNOME extension folder, and a benign process loaded a copy of the guest's stock libm from its temporary directory. Review event 3 appeared at 04:23:27 and startup change 4 at 04:23:29. The audit API supplied `process.temporary_mapping` and `startup.added` without exposing the mapped library path.
- The desktop account could not change permissions on the root-owned launcher. A guest administrator changed its permissions at 04:23:46. The guard reported `package_integrity` at 04:23:59. At 04:24:04 the relay requested a critical GNOME notification with urgency 2 and timeout 0. The unedited screenshot above shows it. Restoring permissions at 04:24:10 led to `integrity_recovered` at 04:24:14.
- A comment-only .txt fixture in /etc/modprobe.d triggered a separate priority 2 configuration change record and critical notification at 04:24:14. No kernel module was installed or changed. Two coverage gaps remained visible in the journal and the audit counts. The guard could inspect only metadata for /etc/sudoers and /etc/sudoers.d/README. Its permissions were left restricted.

## Watchdog and test coverage

The VM runner terminated the guest during the first attempt to simulate an unresponsive monitor. That attempt was discarded. After booting the same disk again, the saved checkpoint still verified. Two subsequent tests exercised the watchdog to completion, one on the candidate and one on 2.1.1. The unit allowed watchdog reports only from the main process.

On the final package, the test paused the main loop at 04:24:19. The guard recorded a stall at 04:24:59. The desktop relay requested a critical warning at 04:25:05. The systemd watchdog expired at 04:25:34. The service manager started a new process at 04:26:04 after the configured restart delay. The queue drained at 04:26:12. The guard confirmed recovery at 04:26:15 and accepted sequence 37. Status returned zero with 46 checks, zero scan or watch errors and one restart. The VM was powered off cleanly. There was a real gap in protection during this test. A restart does not reconstruct missed activity.

| Automated suite on Pop!_OS | Passed | Coverage |
| --- | ---: | --- |
| tests.py | 13 | Scanner and monitor |
| test_audit.py | 12 | JSON and MCP queries |
| test_decisions.py | 10 | Approvals, repeat detection and undo |
| test_security.py | 27 | Package, services, ledger, quarantine and notification safeguards |
| test_resilience.py | 15 | Checkpoints, definition readiness, watchdog messages, audit rollback, executable mappings and alerts |

The 15 additional cases include synthetic reports of a lower signature version, a malformed checkpoint, mismatched scanner identity and a deleted-file mapping. No downgrade was applied to downloaded antivirus data. EICAR and benign fixtures test whether these paths work. They cannot benchmark a targeted attacker. The service raises alerts after observation. Short-lived activity, privileged processes, unseen accounts and compromised system components remain important limitations. See [security boundaries](../../guides/SECURITY.md#privilege-and-data-boundaries).
