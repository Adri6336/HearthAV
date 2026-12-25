# HearthAV Rescue on encrypted Pop!_OS

**Preview 1 baseline.** The [preview 2 retest](VM-RESCUE-RETEST.md) investigates all 88 review items and 32 gaps below. The screenshots, package hashes and results on this page describe the earlier build.

The [Rescue guide](../../guides/RESCUE.md) covers installation, use, limitations and building fresh media. This exercise used disposable QEMU/KVM guests with private OVMF firmware variables, virtual audio and no network adapter. The screenshots came from the running guests.

## Test fixture

- Pop!_OS 22.04 LTS from the System76 recovery filesystem, kernel `6.16.3-76061603-generic`, systemd-boot, an explicit Linux default and Secure Boot off.
- A virtual 44 GiB GPT disk with a 1.5 GiB FAT EFI partition. A LUKS2 partition held the single-PV LVM volume `data/root`. The ext4 filesystem included the home directory.
- A harmless EICAR test string under `/root/offline-check/eicar-test.txt`. SHA-256 baselines covered the fixture, loader configuration, normal boot entry, kernel and initramfs. This exercise did not measure effectiveness against real malware.
- Debian 13 Live, kernel `6.12.122+deb13-amd64`, ClamAV 1.4.6, database 28216, 3,628,218 loaded signatures. The live kernel and initramfs were extracted independently from the ISO and the image package and matched byte for byte. The USB image passed GPT verification.

## Desktop path

Installed the offline companion and image package in the guest. Installed the desktop through the graphical installer with Unified protection. The network-isolated guest needed its missing Ubuntu `libnotify-bin` package supplied locally. The ordinary desktop installer then passed its scanner self-test.

| Step | Observation |
|---|---|
| [Open Offline scan](../../../tests/qa/rescue/desktop-launch.png) | Both the existing console scan and Rescue were available. |
| [Prepare Rescue](../../../tests/qa/rescue/desktop-prepare.png) | The confirmation disclosed EFI staging and the privacy implications of exporting filenames. |
| [Ready for one restart](../../../tests/qa/rescue/prepared.png) | PolicyKit authorized preparation. The private key stayed on the installed volume. A separate confirmation and authorization requested restart. |
| [UEFI selection](../../../tests/qa/rescue/entry.png) | systemd-boot selected the temporary entry. The normal Pop!_OS entry remained present. |
| [Select drive](../../../tests/qa/rescue/selection.png) | The live interface identified the 42.5 GiB LUKS partition and offered encrypted report return. |
| [Disk prompt](../../../tests/qa/rescue/disk-unlock.png) | The native console accepted the guest disk passphrase. The interface returned to graphics and started six workers with 12 GiB RAM and six vCPUs. |

### Full scan and report return

The desktop-launched [live scan](../../../tests/qa/rescue/activity-full.png) ran from 01:50:15 to 02:09:26 UTC on 20 December 2026, **19 min 11 s** including the disk unlock. It completed the directory walk. Coverage was incomplete.

| Quantity | Result |
|---|---|
| Regular files | 187,600 total, 177,306 submitted and 10,294 empty |
| Bytes seen | 10,244,573,243 bytes (9.54 GiB) |
| Excluded entries | 29,272 symbolic links and 12 special entries |
| Matches | 1, the planted EICAR test file |
| Heuristic review | 88 items on 49 files |
| Recognized indicators | 378 matching the Pop!_OS reference and 32 matching packaged HearthAV runtime source |
| Coverage | 32 gaps |

![Rescue report before saving](../../../tests/qa/rescue/complete.png)

Of the 88 review items, 40 came from the desktop application's own per-user source files. Their recorded hashes matched the companion's source manifest. Rescue automatically identifies system-installed runtime sources but has no trusted account-to-home mapping in a standalone session. The remaining items included 25 under `/usr`, 19 under `/var` and four under `/etc`. These are review items, with no additional confirmed infection established by the exercise.

| Gaps | Reason |
|---:|---|
| 26 | Static checks sampled eight windows of binaries larger than 8 MiB. |
| 4 | Two encrypted firmware archives each produced a ZIP directory metadata warning and a ClamAV encryption warning. |
| 1 | The installed Rescue initramfs exceeded the 256 MiB per-file limit. Only the initial heuristic sample was read. |
| 1 | The Debian ClamAV LTS API lacks HearthAV's additional 1.5 nested-layer review callback. |

**Save for HearthAV** [confirmed the encrypted save](../../../tests/qa/rescue/saved.png). A read-only copy of the virtual EFI partition contained a 129,678-byte CMS authenticated envelope using AES-256-GCM. The test path and sample report fields were absent from a plaintext search. The guest audio capture included ready, start, match and report-saved cues. No scan automatically rebooted the guest.

After [Restart](../../../tests/qa/rescue/restart.png), the VM selected Pop!_OS and presented its [normal LUKS prompt](../../../tests/qa/rescue/return-unlock.png). The collection service exited successfully. The [desktop overview](../../../tests/qa/rescue/returned-home.png) linked to the [imported report](../../../tests/qa/rescue/returned-report.png). Opening **Matches** showed the expected EICAR signature and path.

![Imported report and expanded match on Pop!_OS](../../../tests/qa/rescue/desktop-match.png)

The 129,110-byte report was owned by the requesting user, mode `0400`. **Save a private copy…** produced a [mode 0600 export](../../../tests/qa/rescue/exported.png) with identical bytes and SHA-256 `f0e351a3ec110207e0a35e24e189d09506118f5c44507192fdb1dada6eea8f08`. The boot configuration, Pop!_OS entry, normal kernel, normal initramfs and test file passed their original checksum checks. The temporary entry, Rescue kernel, image, return slot, private key, request markers and one-shot firmware variable were gone.

## Standalone USB path

The final ISO booted as read-only USB mass storage, without a Debian kernel supplied by the hypervisor. This used a separate copy of the encrypted guest disk, a fresh UEFI variable store, four vCPUs, 8 GiB RAM and 1024 × 768 graphics. [GRUB](../../../tests/qa/rescue/usb-boot.png) loaded the [standalone interface](../../../tests/qa/rescue/usb-ready.png). The session identified itself as USB and offered an in-memory report.

![USB sound controls](../../../tests/qa/rescue/usb-sound-test.png)

The [sound preview](../../../tests/qa/rescue/usb-sound-test.png) played the warning cue. QEMU’s virtual Intel HDA device captured non-silent stereo audio. Comparing the capture to the First Light WAVs after resampling gave correlations of 0.92 for ready, 1.00 for scan start and 0.92 for the match preview. This checks the virtual output path. Physical sound hardware was not tested.

After unlocking the disk, Rescue started three workers. I deliberately [stopped the scan](../../../tests/qa/rescue/usb-stop.png) after the match appeared in [Scan activity](../../../tests/qa/rescue/usb-activity.png). It finished the active checks. The partial report retained **1,982 files checked, one EICAR match, 45 review items and one coverage gap**. The gap disclosed the ClamAV LTS review limitation. No desktop save control appeared. The shutdown prompt warned that leaving would discard the report.

![Partial USB report with EICAR path and signature](../../../tests/qa/rescue/usb-partial.png)

After shutting down the USB guest, a whole-file comparison of its 44 GiB virtual disk with the source disk, still under read-only inspection in the other guest, found no differences. This check covers this test and disk layout. It does not establish compatibility with all removable media, firmware, graphics or disk controllers.

## Automated checks

From the application source directory run

```sh
python3 -B -m unittest test_alloy test_recovery test_offline_parallel test_rescue test_setup_desktop
```

All 77 tests passed. The Rescue tests exercise strict boot parameters, Secure Boot refusal, unsupported or duplicate devices, invalid selections, partial outcomes, the encrypted handoff, a changed return slot, mismatched request identifiers and malformed encrypted content.

## Tested files

```text
5c8326963670c06612d97f7f6620e7c66d5bbb8c0820d4fd8b3a98b4f8e74ee3  HearthAV-Offline-amd64.deb
6015be6b6df8062ca35f2de06f0dc259658e8154df81739d4933cb2c4a637b8c  HearthAV-Rescue-amd64.deb
944c69859f91da7deedea07993a12635cbc0c9c50bbac9cf366bc6291b153114  HearthAV-Rescue-amd64.iso
d55b4bd95c1950807456bce6431fb0aedb47962407b186cb88716f4d89e0febc  HearthAV-Setup.run
```

These are local checksums of unsigned preview builds.
