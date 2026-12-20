# HearthAV 4.0 to 4.1 upgrade test

**The single-account upgrade passed on Pop!_OS 22.04 LTS.** The guest package log records an in-place upgrade from `4.0.0` to `4.1.0~rc2~dev6.1`. The test ran on December 20, 2026 UTC, the evening of December 19 in Chicago. Each run started with a fresh system disk, rebooted on 4.0 and rebooted again on 4.1. The three distinct boot IDs and the two kernel restart messages appear in the [guest console and package log](upgrade-4.1-console.txt).

| Check | Observed result |
| --- | --- |
| Installation | Both installers verified their package digests and passed their own health checks. The final `dpkg --audit` output was empty. |
| Services | Guard, monitor and FreshClam were enabled and active. The user notification relay was running. No system or user units had failed at the end. |
| Settings and activity | Sensitive detection, the 30-minute sweep and batch size 150 survived. Automatic quarantine and process pausing stayed off. Bash inspection stayed off. The journal recorded exactly one settings migration. |
| History integrity | The original 4.0 history entry retained its sequence and hash. The hash chain and independent guard checkpoint verified. A read-only SQLite integrity check passed after shutdown. |
| Quarantine | The saved vault entry matched before and after the 4.1 reboot. Restoration preserved the original file path, SHA-256 and mode `0640`. The vault was empty afterward. |
| Desktop | The installed GTK window opened on 4.0, on upgraded 4.1 and again after reboot. No startup tracebacks or critical GTK errors appeared. |
| Detection | The self-test passed clean text, EICAR and zipped EICAR. The live background monitor recorded the exact EICAR hash before the manual scan. The manual scan of both files produced one signature hit, no errors and exit code 1. Alert-only mode left the test file untouched. |

The second guest also received the “Possible threat” notification from the installed relay with critical urgency (2) over the session bus. After scanning, the independent guard checkpoint matched the final activity head at entry 27. Read-only checks on the powered-off disk confirmed the hashes from all five checkpoints.

The source regression run used `HearthAV/check-source.py --core` with the development headers. All 753 tests passed across three suites (736, 12 and 5). The scanner self-test and offline LSM policy tests also passed. Python emitted resource warnings about unclosed test sockets.

## Why one guest reported reduced visibility

The [minimal guest](upgrade-4.1-minimal.txt) had a root-only kernel image as the only file in `/boot`. Version 4.0 recorded the unreadable image. Version 4.1 also reported `boot_inventory` and raised a critical `visibility_reduced` event with zero changed files. The [4.1 guard](../HearthAV/guard.py) now requires at least one successfully hashed boot file for that check. A directory listing alone cannot satisfy it.

The second run included the readable distribution file `/boot/config-7.2.15-76070215-generic` before installing 4.0. The kernel image stayed root-only. Both releases tracked 17 system files, reported one incomplete file and showed the same eight firmware gaps. Neither recorded a critical platform change. The installer and the guard applied the same checks in both runs.

## What changed during testing

Three separate issues appeared in the minimal Pop!_OS guest. Each fix went into the 4.1 release. The original 4.0 archive stayed unchanged.

* **Desktop launch.** Without the GdkPixbuf SVG loader, 4.0 could monitor files but could not open its GTK window. The 4.1 system package uses SVG icons too. Its [runtime dependencies](../HearthAV/package.py) and setup instructions now include `librsvg2-common`. The successful run installed this prerequisite before establishing the 4.0 desktop baseline.
* **Checking for optional services.** On this systemd 249 guest, `list-unit-files` with a name filter returned status 1 if no optional gate matched. The [installer](../HearthAV/installer.py) now queries the enabled unit inventory, checks for the gate names and separately inspects loaded units. An unreadable inventory or an enabled gate still stops maintenance.
* **Checking watchdogs.** After package replacement, systemd reported `WatchdogUSec=infinity` on the never-started shield and input services. This stopped the original activation check. For a disabled, inactive and dead unit with no override, the installer now compares the installed file with the verified package and checks its finite timeout. It continues to check the service identity and notification settings. Runtime watchdog monitoring is unchanged.

The [package](../HearthAV/test_security.py), [gate](../HearthAV/test_lsm_package.py) and [watchdog](../HearthAV/test_input_service.py) regression tests cover these changes.

## What the test covers

The guest ran Pop!_OS 22.04 LTS, Linux `7.2.15-76070215-generic`, systemd 249 and ClamAV 1.5.5 on QEMU 6.2 with KVM, six vCPUs, 9 GiB RAM and one persistent ext4 system disk. The test used an ordinary account named `alex`, a graphical systemd user session and GTK on Xvfb. A temporary guest-only sudo rule allowed unattended installation. The guest had no network interface, shared host folders or physical disks.

This checks the [single-account system upgrade](../HearthAV/README.md#installation-and-rebuild). Guided per-user setup intentionally refuses to replace a system installation. The test used the actual installer from each extracted archive. It kept the same account, package database, state directory and boot guard checkpoint across reboots.

## Reproducing the run

1. In a disposable guest, install the runtime dependencies from the installation guide. For the main run, include the matching distribution kernel configuration in `/boot` alongside the root-only kernel. To reproduce the visibility warning, start with only the root-only kernel in that directory. Provide fresh ClamAV definitions and start a desktop session. Keep separate copies of the [original 4.0 release](https://github.com/Adri6336/HearthAV/tree/399deee849f44ef786690f7dece060fd33aab982) and the current release. Verify each archive with its own key, signature and checksum list before extracting it.
2. As the desktop user, run `./install.sh --sha256 VERIFIED_DEB_SHA256` in the extracted 4.0 `HearthAV/` folder. Wait for startup checks to pass. Run `hearthav settings sensitivity=sensitive sweep_minutes=30 batch_size=150`. Quarantine a harmless file with known bytes and mode 0640 using `hearthav quarantine ABSOLUTE_PATH --sha256 FILE_SHA256`. Save the vault entry and activity head. Open and close the desktop.
3. Run `systemctl reboot`. Confirm a different boot ID under `/proc/sys/kernel/random/boot_id`. Verify 4.0 health and data retention before running the 4.1 archive's `./install.sh --sha256 VERIFIED_DEB_SHA256` with the new package digest. Leave the existing boot services in place for the installer to upgrade.
4. Check the installed package version, `hearthav status`, `hearthav audit security`, the installed guard's `verify` command and the system and user services. Check the original history entry at its sequence number and verify the chain against the independent guard checkpoint. Compare settings and vault contents with the saved values. Open the new desktop.
5. Reboot again. Repeat the checks, restore the original harmless file by its saved quarantine ID and verify its SHA-256 and permissions. Run `hearthav self-test`. To check alert delivery, start an `org.freedesktop.Notifications` receiver on the session bus. Write a clean document and a non-executable EICAR test file to Downloads. Confirm a matching event in the history before starting an explicit scan of the two files. Confirm final service health and check for failed units.

## Coverage limits

* QEMU booted the guest kernel directly in BIOS mode. Both versions reported eight firmware visibility gaps. The service account could read metadata for the root-only kernel image but could not hash it. No kernel permissions were changed. The test did not exercise an EFI bootloader, Secure Boot, encrypted disks or the separate Rescue and offline media.
* FreshClam started and stayed enabled. The guests used preloaded database 28216 with 3,628,218 signatures. The offline lab prevented network refreshes. The optional [Firefox site list](../HearthAV/WEB.md) was unconfigured and showed as offline. The test used clean data and the inert EICAR test string.
* GTK startup checks used a visible X11 window in Xvfb. A test D-Bus receiver stood in for the desktop notification server during the second run. The test did not exercise a physical display, sound, a human password prompt, GNOME or Wayland interaction, or every desktop control.
* This run covers the default single-account system package with automatic response off. Other distributions, the separate per-user installer, managed installations, Unified and optional enforcement policies need their own validation.

## Tested release files

Both guests checked the public keys against their respective fingerprints, verified the detached Ed25519 signatures and checked all listed SHA-256 hashes. The installed file manifest also passed independent verification inside the guest. The 4.1 preview uses a new one-time signing key. Use an independent trusted source to authenticate its fingerprint before installation. See [verification instructions](../HearthAV/VERIFY.md).

| SHA-256 | 4.0.0 | 4.1.0~rc2~dev6.1 |
| --- | --- | --- |
| Public key PEM | `81a3d322ec78149dab8533124b7637ef16986194d2fd186afb3ca3b7f223501f` | `e75f37b50dd792688721b13e32b24c8baaa8c06cc18beb32f08e02b6f9a606cb` |
| Linux archive | `30e2d154d03e98c4778ca37f5aab386b5489ad94a829343de6d775061fda9142` | `631831c43ecfd4b64516bbcdf42c3fea1d9c296d0cec38575737b69567f67d72` |
| Desktop Debian package | `4fd1f2e37af7366c4772d64c68010d404d295b92ce175099160e117cb0e21821` | `d14835b29e5bc41e367a2d59987cc8639ad75538d9bdf575a5d6a4ed3d77df49` |
