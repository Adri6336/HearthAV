# SteamOS lifecycle journal

## Test scope and baseline

On 2026-12-20 UTC I downloaded the [SteamOS 3.8.14 recovery image](https://steamdeck-images.steamos.cloud/recovery/steamdeck-oobe-repair-20260707.10-3.8.14.img.bz2) from Valve. Its 3,357,999,306 compressed bytes matched the [previous local record](../../HearthAV/VM-SETUP.md) at SHA-256 `4254ee02ec34ae8add9aceef1881a2ce675a9d0176171df92e0eaa1bf014c594`. The recorded digest is a consistency check. It supplies no independent publisher signature.

I booted independent copies using QEMU 6.2, KVM, OVMF, 4 virtual CPUs, 6 GiB RAM, USB storage and user-mode networking. Each copy had an enlarged home partition, a serial console and a temporary [systemd test unit](https://www.freedesktop.org/software/systemd/man/latest/systemd-debug-generator.html) supplied through the guest kernel command line. A read-only second virtual disk carried the installer and test scripts. No host directories or user data were shared. The helper ran all product steps as the guest desktop account `deck`, UID 1000. The guests reported SteamOS 3.8.14, kernel `6.16.12-valve24.4-1-neptune-616-gfe145653a794`, and Podman 5.5.2.

The recovery environment mounted its root read-write. These tests exercise a real SteamOS userland and kernel in recovery mode. They cannot establish behavior on an installed Steam Deck with an immutable root, a physical GPU or a firmware update.

## Before retest

- The signed preview installer has SHA-256 `5b0d500bf827924b4d7673a24376d368f9b441740c92c0adb141a99a44d14f34`. The test candidate has SHA-256 `c9aa392e6f8b92a237ab49517be88bdb64be65b562dd24fd667bf325bc821ca9`. Both display the same preview version. File hashes identify each build.
- The intended path is the terminal installer in a desktop session. It offers the home scanner, declines Unified, builds inside rootless Podman and keeps the application and definitions under the guest's home. The online updater is separate from the scanner.
- VM setup produced two `Repartition Root Disk` startup failures during first boot and an overlay compatibility warning from the SteamOS home filesystem. These appeared before the app was installed. The enlarged home mounted with 12 GiB available. Podman completed its container build despite the warning.
- In the upgrade guest the signed preview passed setup and its plain, EICAR and ZIP controls. The scanner reported ClamAV 1.4.6, 3,628,218 signatures, daily 28216 and Landlock ABI 7. Boot ID `35cbb172-ea79-4bcc-a9b3-aacb6137010c`.

## Test infrastructure corrections

- The recovery environment regenerated its GRUB configuration, removing the temporary serial test unit on the first reboot. The guest booted to KDE with no test output. I reapplied only the guest test arguments to its regenerated GRUB entry while powered down. The app and home persisted.
- The first upgrade precheck called `steam.needs_update()` against the old installer. That helper was introduced in the audited source. The guest stopped the test before the upgrade. I changed the harness to verify all three databases on both versions and test the new API where present.
- The desktop power key suspended the guest. Subsequent checks used a normal in-guest `systemctl reboot` and re-opened the same virtual disks after QEMU exited on reboot. A new boot ID and an installed-source comparison distinguish restart persistence from a fresh install.

## First candidate observations

- The clean candidate installed in a separate copy, boot ID `18514e0c-4c4f-427f-86d3-bacba75a689d`. The application's setup self-test passed. A second FreshClam check reported main 63, daily 28216 and bytecode 339 current. It also warned that the container supplied engine 1.4.6 and recommended 1.4.7. This remains a distribution dependency concern. A definitions update does not upgrade the engine. Recheck the base package when preparing a release.
- The scanner container reported home-only mode and had only loopback. The guest test media were invisible to the scanning container. A two-file manual scan found the non-executing EICAR test string, returned exit status 1, and reported no other reviews, limits or errors. Both files remained in place.
- After reboot, boot ID `cb7288ef-76f0-4c06-9fe2-dd4099c3239a`, the installed source still matched the first candidate. The same two-file check returned exactly one EICAR match. The installed Wayland launcher opened a visible HearthAV window with **Manual scans only**, the home-folder restriction and the previous test alert. Closing the window returned successfully. GTK logged two missing optional desktop integration modules, `colorreload-gtk-module` and `window-decorations-gtk-module`. The window rendered and closed normally.
- The removal command passed. A further boot, ID `5a59d3da-db71-4330-9402-2cd016996bc6`, found no app directory, menu entry, sign-in unit, inspector autostart entry, host scanner, host controller or Podman container. The 53,248-byte history database, test files, 108 MiB of definitions and two container images remained. Retention of user data, downloaded software and updates is documented. Removing HearthAV does not free all space used by dependencies.
- The second path started with the signed preview. On the old disk after a reboot the installed files matched that bundle and the two-file scan passed. Updating to the first candidate replaced the installed scanner, Steam launcher and container image. The setup self-test, updater and two-file manual scan passed again. The guest started this harness before the display environment was exported, so these CLI checks used the configured scanner container with an explicit guest-home mount. The independent fresh-install run above used the actual Wayland path.
- The upgraded guest rebooted from ID `f71c3398-872a-41de-bf15-cb7a5961966b` to `d9eac17c-aa3f-4e0f-b25f-766631de7f85`. Keeping a current daily list, I temporarily moved the guest's bytecode database aside. The installed `needs_update()` changed from false to true. The application's updater downloaded and tested bytecode 339. The predicate returned false again. [The new guest controls](../../HearthAV/vm/steam_controls.py) then verified the installed code, loopback-only scanner, clean file and EICAR outcomes. Removal passed.

## SteamOS retest for revision 2

The SHA-256 of the installer tested in the revision 2 cycle was `1bc27c9a486b0d09be94449e42eeca48d440634df7dc01600fa13cd789323db7`. The changes since the first candidate affected `core.bin`, `setup_core.py` and `deception.py`. I verified ZIP integrity and compared the bundled SteamOS launcher, installer, desktop, scanner, CLI, container reader and decoy module against the working source. Both guests used their own copy of the hash-checked bundle. The clean path started with a fresh copy of the Valve image. The upgrade path started with a powered-off copy of the signed-preview installation.

These results apply to the stated SHA-256. Subsequent changes to the native system service need a separate comparison. SteamOS does not run that service.

For the acceptance checks, the installer is run as `deck` with `--terminal`. The guest harness waits for the desktop display and checks that `--check` selects the home scanner and `--unified --check` declines. For the in-guest controls, copy [steam_controls.py](../../HearthAV/vm/steam_controls.py) alongside a verified build in a disposable SteamOS desktop.

```sh
set -e
bundle=./HearthAV-Setup.run
candidate=1bc27c9a486b0d09be94449e42eeca48d440634df7dc01600fa13cd789323db7
printf '%s  %s\n' "$candidate" "$bundle" | sha256sum --check -
sh "$bundle" --check
sh "$bundle" --terminal
python3 -IB steam_controls.py "$bundle" "$candidate" --refresh
```

Repeat the helper without `--refresh` after reboot. The helper compares five installed files against the tested installer, checks the launcher and scanner container, creates two temporary text fixtures in home and expects one signature match. It records scan history and removes only its temporary fixtures. The [non-executable EICAR control](https://www.eicar.org/download-anti-malware-testfile/) is a functional check. It cannot establish real-world malware coverage. Close the app, run `sh "$bundle" --terminal --remove`, reboot again and check the app directories, service state, Podman containers, test files and history.

### Results for the tested revision

Both paths passed all three phases. The six guest boot IDs and installer hashes were checked against the serial logs. Both guests completed their shutdown after the last phase.

| Phase | Clean installation | Direct upgrade from signed preview |
| --- | --- | --- |
| Installed and tested | `196a3410-bd09-46e2-ba92-b1d2864bd43e` | `3bb2865e-f152-42ef-94ed-5fa9c96c8027` |
| Rebooted, tested again and removed | `519a1456-bfa1-428f-82f7-e54378793af7` | `81499c36-4326-4808-b7ec-c77131861557` |
| Rebooted after removal | `fb73b773-ab15-4082-b3d7-553d5e301c82` | `b7061085-71a3-4395-be8b-2ffb17465f9e` |

- Both paths ran with the guest's Wayland display available. On upgrade, the earlier installed scanner matched the original signed setup file before replacement and the Podman image ID changed. Both installers passed the plain-text, EICAR and ZIP controls. The installed app files matched the tested bundle before and after reboot.
- Both explicit network update checks succeeded on the current main, daily and bytecode databases. On the upgraded guest after reboot I moved the bytecode list aside again. The installed predicate requested an update. FreshClam retrieved, tested and installed version 339. This exercises a missing-list repair. There was no change of main or daily version during these runs.
- All four manual scans, before and after reboot on both paths, saw the clean and inert files intact. Each found exactly one EICAR match, zero reviews, zero coverage limits and zero errors. Each scanner reported home-only mode and loopback-only networking.
- Each post-removal boot reported the user scanner and host service inactive. There were no scanner containers or startup entries. History, user test files, 108 MiB of definitions and the downloaded images remained. The upgrade guest retained both the previous and replacement scanner images. Podman reported a logical size of 491 MB per scanner image. Shared layers make this a poor estimate of physical space used. No image pruning was requested or attempted.

The first candidate's GUI and both revisions' terminal and container checks cover different paths. The revision 2 scan helper exercised the production Wayland container configuration. A visual inspection of the window was performed on the first candidate only. Both runs used the same desktop GUI and SteamOS launcher source. The installed operating system, trusted boot, actual hardware, physical display and an updated ClamAV engine remain outside this evidence.

## Revision 3

The common test bundle has SHA-256 `c77c9437a52b6964a3d885c59284c987d7ddf363e1e4e6c3f9a9091fc9638bdf`. The two guest copies matched this hash. I compared all 73 archived files with revision 2. Only `core.bin` and `setup_core.py` changed. The SteamOS launcher, desktop installer, scanner, GUI and decoy code matched the working source. The native system service remains outside the SteamOS installation.

For this run, use the same terminal procedure above with the revision 3 hash as `candidate`. The clean path starts with neither the application nor the definitions directory. The upgrade path uses an independent fresh copy of the same verified Valve image. Install the signed preview first, verify its files, then run the common installer on that guest without first removing the preview. The digest of each installer and the actual provisioned files distinguish the builds even though the displayed preview version is unchanged.

The clean run passed. Setup retrieved daily 28216, main 63 and bytecode 339. A second update check reported them current. Setup passed the clean, EICAR and ZIP controls. Installed-file hashes matched before and after reboot, and both home-only scans detected only the EICAR marker. The scanner container had only loopback. The post-removal reboot showed no active services, app, containers or startup entries. The guest retained its history, notes, 108 MiB of definitions, base image and scanner image.

The separate upgrade guest took almost nine minutes to install the signed preview, including its first definition download. The serial harness redirected installer output to files. An apparently stalled download was still progressing when checked in the guest. It finished without an intervention. The previous scanner passed its controls and the installed application files matched the signed preview before upgrade.

The direct upgrade passed. Its scanner image changed. After reboot the updater detected the intentionally missing bytecode list despite a current daily list, downloaded bytecode 339 and tested the database successfully. Both manual scans passed, as did removal and the subsequent reboot. The guest logged a virtual clock warning during the baseline install. These elapsed times are observations about this lab run only.

| Phase | Clean installation | Direct upgrade from signed preview |
| --- | --- | --- |
| Installed and tested | `4bb8fabd-a419-4db7-a91b-14824ecceada` | `de3e6483-8961-4679-aab8-e6f11d7c48cd` |
| Rebooted, tested and removed | `9d5a40d3-65ee-4b7e-95cb-8d4dc69616b8` | `b64da1be-4278-4363-b4fe-1b0c0da010f4` |
| Rebooted after removal | `cf1c9829-51d6-4f22-96ba-93615a5fbf7a` | `925f1ef7-03a6-4b2d-ae5d-5f40bbe5a3f3` |

## Revision 5

The revision 5 bundle has SHA-256 `6c2e8215ab53d9e7437feaab1a4d2710ce4c63ff19b813f8062b230c1ea17827`. Both guest copies matched this digest. The archive integrity check passed. Of the 73 members, only `hearthprobe_deobfuscate.py` and `hearthshell_deobf.py` differed from revision 3. The clean run used another fresh extraction of the verified Valve image. For the upgrade run I reused the powered-off revision 3 clean guest after removal and its post-removal reboot. This preserves its cached definitions and Podman layers. The upgrade sequence installs the original signed preview, verifies its deployed files and then installs revision 5 directly over it.

The clean lifecycle passed. The installer declined Unified and passed the plain-text, EICAR and ZIP controls as `deck`. It downloaded definitions and the separate updater confirmed main 63, daily 28216 and bytecode 339 were current. The installed desktop files matched the bundle before and after reboot. After reboot the harness also compared both changed Python files byte for byte with the installer. Each manual scan of the two unchanged files found one EICAR marker, zero heuristic flags, zero limits and zero errors. Both scanner containers reported home-only mode and only loopback. Removal and the subsequent reboot left no app, active scanner, startup entry or container. History, the user's notes, 108 MiB of definitions and Podman images remained.

The direct upgrade also passed. Both setup self-tests succeeded and the scanner image changed. Both manual scans returned the expected single EICAR match, with no heuristic flags, coverage limits or errors. After reboot the installed copies of both changed modules matched the candidate. With daily current, temporarily removing the bytecode list triggered the expected pending-update state. The updater downloaded and validated bytecode 339. The pending state cleared. After removal and another reboot no HearthAV services or containers were active and the guest retained three scanner images from the three installations.

| Phase | Clean installation | Direct upgrade from signed preview |
| --- | --- | --- |
| Installed and tested | `c432a4e7-181f-462d-b8c2-133d9ff0d815` | `d4c48ead-11c0-4f65-9543-eb1c2b075a80` |
| Rebooted, tested and removed | `485cda78-4a5a-4020-8cc6-ad114a1c2ef3` | `38ca70b1-0bb8-4e22-9ea4-27d6a8f2cc89` |
| Rebooted after removal | `f9425621-15bf-4e7a-9c38-a078195d10f7` | `e6a8d530-0b15-4f29-8f94-e0ea17109a49` |

These checks used the production Wayland container settings and the CLI. They do not exercise every code path in the changed Python helpers. There was no `FutureWarning` in either guest's captured output. FreshClam again recommended upgrading the engine from 1.4.6 to 1.4.7. As with revision 2, neither the startup of the full GUI on this revision nor an installed Steam Deck was tested here.

## Revision 6 and the TAR regression

The revision 6 installer has SHA-256 `544786fedb1c1e5075a74cc8c660d634b1d3da23864077a6ed44351629db5e14`. Archive integrity passed. The only change among 73 members was `hearthprobe_containers.py`, SHA-256 `e9f91d803467778c0b4f5cd9d21982d0890a6df1997f29c937ce878a85bed590`, which matched the working file. A fresh extraction of the hash-checked recovery image supplied the guest disk. Its original size, 8,120,172,544 bytes, agreed with its partition table. I used the same clean-install procedure and test media layout as revision 5.

For a focused regression test, I compared two benign byte strings. One was English documentation mentioning the word `ustar`, the other an ordinary archive with `notes.txt` generated by Python's `tarfile` in USTAR format. The older bundled `_find_tar_in_overlay()` returned a TAR at offset zero for both samples. The revision 6 helper returned no archive for the documentation and identified the real archive at zero. This is a parser-level check of the false identification.

On boot `afa65b71-aeb5-4999-99cc-35d1c4f4091d`, a clean revision 6 installation passed. The app declined Unified and its setup tests passed on clean text, EICAR and ZIP. FreshClam retrieved and then confirmed main 63, daily 28216 and bytecode 339. ClamAV reported 1.4.6 with 3,628,218 signatures, and its updater still recommended 1.4.7. The installed application matched the bundle. The home-only scanner had only loopback, returned one EICAR match and left both files intact.

On reboot `0e6b4388-7926-42f0-a6f7-1f29e20d16aa`, the installed modules still matched their bundled copies. The deployed TAR helper correctly distinguished the two fixtures in the guest. The repeat home-only scan again found one signature match, zero flags, zero coverage limits and zero errors. Both fixtures were unchanged. Removal passed.

On boot `625c3e39-6264-43a8-9645-1afd388da8dc`, the scanner and host service were inactive. No HearthAV app, container or startup entry remained. History, user notes, 108 MiB of definitions, the base image and one scanner image were retained. All three boots passed the serial checks and the guest shut down. Revision 6 covers clean installation and definition updates on the recovery image. The last direct application upgrade tested on SteamOS was to revision 5. The latest build's GUI, physical hardware and immutable installed system remain unverified.
