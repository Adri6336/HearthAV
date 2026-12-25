# Graphical installer VM checks

**For the current source checkout**, see the [audit journal](../../../../research/old/core_hearthprobe/reports/hearth-audit.md) and [build guide](../../guides/VERIFY.md#build-the-release-files). The GTK self-test failure in that audit applies to the older dev6.2 installer. Identify each new candidate by digest before repeating these checks. The current guest probe waits for a confirmed quarantine when automatic quarantine is enabled. Allow at least 2 GiB of available memory for the independent scan in addition to the running monitor.

See the [follow-up lifecycle journal](../../../../research/old/core_hearthprobe/reports/vm-lifecycle.md) for the newer installer, direct upgrade, protection, reboot and removal results. It links the [SteamOS trials](../../../../research/old/core_hearthprobe/reports/vm-steamos.md) and [offline and package checks](../../../../research/old/core_hearthprobe/reports/vm-release.md). The [native guest probe](../../../tests/vm/desktop_lifecycle.py) checks both background and manual results.

**Historical build only.** These observations apply to the hash below. The [signed manifest on GitHub Releases](https://github.com/Adri6336/HearthAV/releases) lists a different setup file, and the [source audit](../../../../research/old/core_hearthprobe/reports/preview-audit.md) made later changes. Repeat the guest tests on each new candidate before carrying over any pass.

Tested December 17–18, 2026 on four fresh x86-64 QEMU/KVM guests. The tested installer was built from the working tree including the unified core. The final test used the same file in every guest. Its SHA-256 was `3d3d0ebf6d9cc7c20dafe5b24ab5c9cc8d4c4af68d73c13e2288e4315b94809f`. Repackaging the same inputs produced identical bytes. This identifies the tested file and does not authenticate its publisher.

**Build scope.** The tested installer contains native binaries built with local core changes, including the Debian kernel compatibility fix described below. Those native source changes are outside this desktop and installer commit. Rebuilding the core from this commit alone will produce a different build. Repeat the kernel and service checks before using a rebuilt installer.

| Guest and kernel | ClamAV | Protection observed | Install | Scan | Threat update | Update or change | Remove |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Ubuntu 24.04.5 LTS, 6.8.0-155-generic | 1.5.5 | Unified, limited network monitoring | Pass | Pass | Pass | Pass | Pass |
| Debian 13, 6.12.122+deb13-amd64 | 1.4.6 | Unified, BPF LSM monitoring | Pass | Pass | Pass | Pass | Pass |
| Fedora 45 Cloud, 7.2.11-300.fc45.x86_64 | 1.4.7 | Unified, BPF LSM monitoring, SELinux enforcing | Pass | Pass | Pass | Pass | Pass |
| SteamOS 3.8.14 recovery environment, 6.16.12-valve24.4 | 1.4.6 | Home file scanner in rootless Podman | Pass | Pass | Pass | Pass | Pass |

## What was checked

1. Start from a clean disk, provision a test desktop account and display, and run `sh HearthAV-Setup.run --check`. Launch the graphical installer as that user and accept the recommended settings. Check the applications menu entry, scanner self-test, and on native systems both `systemctl is-active hearthd` and `systemctl --user is-active hearthav-desktop`. Compare `hearth-ctl status` with the kernel’s available features.
2. Check the built-in clean text, EICAR and zipped EICAR results. Run the installed scanner over a clean letter and the non-executable EICAR example from [test_engine](../../../src/scanning/scanner.py). On native systems add a benign shell script and check for the separate hearth-scan-worker process. Each manual scan reported one signature hit, zero limits and zero errors. The native background monitors independently reported one hit and zero scan or watch errors. Test files were left in place. No live malware was used.
3. Download current signatures from the official FreshClam service. Trigger a second check by restarting the native updater or running the separate SteamOS updater. All reported daily 28214, main 63 and bytecode 339 current. Each scanner loaded 3,628,220 signatures. Debian and the SteamOS container supplied ClamAV 1.4.6. FreshClam recommended 1.4.7 and still updated the lists. The installer uses distribution packages for the engine.
4. Reopen the installer and run **Update or change**. The installed app was replaced and retested, including a fresh container build on SteamOS. This covered repair and updating between development builds. A future released version and a change in threat-list version between the two checks remain untested. Reboot checks covered the three native guests. Repeated the Debian reboot after fixing the updater conflict. Also switched Fedora to **File scanner** and verified that the core and sign-in service stopped.
5. Confirm **Remove HearthAV**. Verify the app directory, menu and optional desktop shortcuts, user unit and enablement link, system units, executables and core configuration were gone. Check that no HearthAV service or scanner container remained active and that history and the original test files remained. Shared dependencies and cached downloads are intentionally retained. See [removal details](../../../README.md#update-or-remove-the-preview).

## Issues found and fixed

- The Debian kernel rejected a compiled network hook because it lost the return value bound when a boolean was negated. Returning the same denial on an explicit branch allowed the verifier to accept the hook. Two optional UDP reporting probes still logged permission errors in the Debian trial. Network telemetry can be incomplete.
- Debian’s package enabled the daemon and two competing FreshClam jobs. A reboot produced a log lock conflict. Setup now checks after package installation and keeps the daemon when all three are enabled. After reboot the single updater ran successfully.
- Fedora’s ClamAV development package selected OpenSSL 3 headers. An explicit request for OpenSSL 4 headers conflicted with them. DNF now selects the matching dependency. Fedora’s enforcing SELinux policy also denied the optional firewall controller’s socket inventory. Setup leaves that controller off under enforcing SELinux. No SELinux policy was relaxed.
- The desktop monitor needed its own connection to the unified alert stream to use the additional scan worker outside managed mode. The desktop remains alert-only.
- The SteamOS session selected GDK 4 ahead of GTK 3. The wizard now requests GDK 3 explicitly. The first window size hid options on smaller displays. The installer sizes the page to the available work area and supports scrolling.
- Ubuntu created a group-writable Desktop for a private user group. Setup now checks group membership and permits the shortcut there. The failed attempt restored the earlier installation. Retrying created the icon and removal cleared it.

## Test boundaries

The native guests used Ubuntu's Noble server cloud image, Debian's generic cloud image and Fedora's Cloud Base image with GTK 3, Xvfb and desktop test tools added. GUI actions used the real installer with a virtual display. The disposable account had administrator permission and a guest-only authorization rule for pkexec. The desktop password agent, file manager double-click behavior and full GNOME or KDE distribution images were outside this test.

The SteamOS guest booted Valve’s recovery image with its own kernel and initramfs, a separate empty home disk, the deck account and virtual KWin with XWayland. The root filesystem was mounted read-only during setup. A separate launch also exercised the Wayland socket. This does not cover an installed Steam Deck, Gaming Mode, device upgrades or physical hardware. The installer leaves the unified service off on SteamOS.

No blocking profile, automatic quarantine, managed enrollment or service guard was enabled by setup. These checks exercise the preview lifecycle. They do not establish detection quality or release readiness.

## Guest images

| Image | SHA-256 |
| --- | --- |
| [Ubuntu Noble amd64 cloud](https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img) | `8b30889c4dd7210ebb9a875fb57ea0a678064afcbeea2c73fc921352dacf8757` |
| [Debian 13 generic amd64](https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2) | `92a8719093c4412930e76414d0a45cda31015dad9a655654a7b30e5aa59ac745` |
| [Fedora Cloud Base Generic 45-1.4](https://download.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2) | `50bdc5e70f6a24f540932d15411c1c6ae9fcfa40fb990d876d83c5cc823b2ad0` |
| [Valve steamdeck-oobe-repair-20260707.10-3.8.14](https://steamdeck-images.steamos.cloud/recovery/steamdeck-oobe-repair-20260707.10-3.8.14.img.bz2) | `4254ee02ec34ae8add9aceef1881a2ce675a9d0176171df92e0eaa1bf014c594` |

The Ubuntu and Debian links track moving images. The hashes above identify the images used here. The SteamOS hash was computed locally.
