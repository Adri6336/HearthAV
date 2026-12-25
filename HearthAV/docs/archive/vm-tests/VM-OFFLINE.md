# Encrypted Pop!_OS offline scan test

This is a test of the [desktop startup flow](../../guides/OFFLINE-STARTUP.md). The guest booted from its own encrypted disk through UEFI. HearthAV requested the one-time boot from the desktop. The scanner started before the normal root mount and continued into the installed system when it finished.

## Test system

- QEMU/KVM on x86-64 with OVMF, private firmware variables, six virtual CPUs, 12 GiB RAM and no network adapter. Only a disposable virtual disk and read-only installation media were attached.
- Pop!_OS 22.04 LTS provisioned from the recovery filesystem, kernel `6.16.3-76061603-generic`, systemd-boot 249 and an explicit `Pop_OS-current.conf` default. The GNOME test account used automatic login. Disk unlock and PolicyKit authorization were still required.
- GPT with a 1.5 GiB EFI partition and a LUKS2 partition containing LVM. The ext4 root volume included the home directory. The scan covered this volume, excluding the EFI partition and other filesystems.
- ClamAV 1.5.5 with local database 28216 and 3,628,218 signatures. The guest had a harmless EICAR test file at `/root/offline-check/eicar-test.txt`. It was never executed.

## Results on December 19, 2026

| Desktop and companion | Scan time | Files checked | GiB seen | Matches | Review | Gaps |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [Initial build](../../../tests/qa/offline-uefi/first-scan.png) · `f442909` | 88 min 54 s | 177,283 | 9.09 | 1 | 488 | 238 |
| [Updated build](../../../tests/qa/offline-uefi/complete.png) · `2eb2780` | 87 min 33 s | 177,296 | 9.11 | 1 | 488 | 238 |

Both runs went from [preparation](../../../tests/qa/offline-uefi/prepared.png) through [read-only inspection](../../../tests/qa/offline-uefi/running.png) to the [desktop](../../../tests/qa/offline-uefi/returned.png). The two guests had slightly different files after the installer update and cancellation test. Both returned automatically and identified the root-owned EICAR file. The [updated report](../../images/HearthAV-Offline.png) showed the Linux path and the signature `Eicar-Test-Signature`.

**Coverage was incomplete.** The final report separated the single signature match from 488 heuristic findings, with 256 review details retained. Heuristics also flagged software in this test environment, including the installer. Those observations need review and are not confirmed infections. The 238 gaps included 109 ZIP metadata limitations, 91 large binaries that received sampled static checks and two Firefox archives that hit the ClamAV time limit. For example, HearthAV's 42-entry sound bank exceeds the private-store check's 32-entry ZIP limit. The normal signature check still runs on these ZIPs.

The return service succeeded, removed both temporary EFI files and cleared the pending records. The normal loader, entry, kernel, initrd and test file retained their original hashes. For the updated run the in-memory report, saved report and private copy were byte-identical at 141,268 bytes with SHA-256 `218a361ae017e514abc2ca350cf29f373bc20f8ed3578db35ad52aeb79d91121`.

## Parallel scan retest on December 19, 2026

The previous guest disks had been discarded. A fresh guest used the same encrypted layout, six vCPUs, 12 GiB of RAM, kernel, signature database and test file. The cached Pop!_OS 22.04 LTS NVIDIA ISO matched the [System76 download checksum](https://system76.com/download-pop/) `2b622525da3fd4deb913540810ffe68651a529acd57bcf44bb7f69df6161fec0`. The software installation and generated files changed slightly between tests. These are individual runs, with times from the scan report excluding preparation, disk unlock, the summary countdown and OS startup.

| Run | Scan time | Files checked | GiB seen | Matches | Review | Pop!_OS | HearthAV source | Gaps |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Previous build | 87 min 33 s | 177,296 | 9.11 | 1 | 488 | — | — | 238 |
| [Preview 4](../../../tests/qa/offline-uefi/parallel.png) | 18 min 08 s | 177,286 | 9.09 | 1 | 122 | 378 | — | 33 |
| [Preview 5](../../../tests/qa/offline-uefi/preview5.png) | 18 min 13 s | 177,296 | 9.10 | 1 | 50 | 378 | 72 | 32 |

Preview 5 ran **4.81 times as fast**, saving 69 min 20 s. It submitted all 177,296 nonempty regular files on the root volume. There were 10,301 empty files, 29,271 links and 12 special entries. Six separate workers loaded the same 3,628,218 signatures and scanned open files concurrently. The scanner still used the private read-only mount and the native engines reported Landlock ABI 7.

### What triggered review

The original JSON kept only 256 of 488 review details. To investigate the missing context, we replayed the old static checks on 176,777 nonempty regular files from the ISO under `usr`, `etc`, `var`, `boot` and `opt`. Among the 411 indicators on 382 files were 155 capability combinations, 112 recovered-text signals and 63 deep binary signals. Common sources included firmware, Tcl data, certificates, package metadata and documentation. A comparison by path and exact reason retained all 411 indicators and added 10 with expanded inspection. Static gaps fell from 197 to 28. This replay did not include ClamAV, installed applications or generated files.

Both new VM runs retained **500 heuristic indicators** and one EICAR match. All 501 path-and-reason pairs agreed between the two reports, including repeat counts. Of these, 496 also had identical SHA-256 digests. The remaining five were on the rebuilt installer, `engine.c` and two package status files that changed during the update.

- The [first retest](../../../tests/qa/offline-uefi/parallel-report.png) separated 378 indicators across 349 exact distribution files. Of the 122 remaining indicators, 80 came from files matching the HearthAV build.
- The [final report](../../../tests/qa/offline-uefi/preview5-report.png) also separated 72 expected indicators across 19 [HearthAV sources](../../../tests/qa/offline-uefi/preview5-source.png). Both groups were checked against their packaged indexes. They remain inspectable and exportable. See the [matching conditions](../../guides/OFFLINE-STARTUP.md#read-the-result).
- All 50 remaining review items on 37 files were examined by comparing hashes with the ISO and build artifacts. Of these, 39 matched 31 distribution files, including firmware, system configuration and package metadata. Eight matched the installer and two compiled HearthAV programs. Three were capability signals in the local manual index and the current and previous dpkg status files. These files remain visible for review. A matching digest alone cannot establish that software is safe in its current context.

The 89.8% reduction describes items requiring review. It does not measure a false-positive rate or establish malware recall. These tests used a stock OS, synthetic regression cases and a harmless test signature.

### Where coverage still stops

The original 238 gap count included 109 ZIP directory warnings, 91 sampled binaries, 32 incomplete embedded-content checks, two sampled scripts and two Firefox timeouts. The saved summary did not identify the other two. The replay accounted for 106 of 108 distribution ZIP warnings by checking larger directories and matching signed data descriptors. The additional contiguous static pass covered 62 more binaries and one script in that replay.

The final **32 gaps on 30 files** were all present in the GUI and export.

| Count | Remaining check |
| ---: | --- |
| 26 | Binaries larger than the contiguous static budget, including Firefox's `libxul.so`. Eight windows were checked. |
| 1 | The desktop installer exceeded the script budget. The sampled checks and embedded-content review still found indicators. |
| 4 | Two encrypted firmware archives, `X3fw.ncf` and `X3fw-pxe.ncf`, each generated both a ZIP metadata gap and a ClamAV encryption warning. |
| 1 | Embedded-content review was incomplete on Firefox's `browser/omni.ja`. The engine reports a combined layer, byte or read limit. |

No ClamAV timeout remained in the final run. The first retest still had one on `browser/omni.ja`. The final companion increased the offline time limit from 120 to 180 seconds and the embedded prefix budget from 32 to 64 MiB. The firmware and Firefox gaps still make the overall result incomplete.

### Return and export verification

Both runs went through desktop [preparation](../../../tests/qa/offline-uefi/preview5-ready.png), PolicyKit, the one-time UEFI entry, LUKS unlock, [read-only inspection](../../../tests/qa/offline-uefi/preview5-running.png) and [return to the desktop](../../../tests/qa/offline-uefi/preview5-return.png). Both identified `/root/offline-check/eicar-test.txt` as `Eicar-Test-Signature`. The return service succeeded, the temporary EFI and request files were removed, and the original boot and test-file hashes matched.

The first private export survived a normal reboot. The GUI protected it when the same filename was selected again. Saving to `HearthAV-second.json` produced a mode `0600` copy identical to the in-memory result and the mode `0400` saved report. The final report was 126,690 bytes with SHA-256 `162da2190a59d635b733d0b9bcdeddc669f81d216a76861613a3f731288fa7bc`. After the next normal reboot the selected entry was `pop_os-current.conf`, the one-time request was gone and the saved report still matched the private copy.

The 414 local regression tests passed, including out-of-order replies, cancellation, source and distribution matching, metadata changes, streamed ZIPs and failed reads. The GTK checks exercised both recognized-file sections. Native verdict tests passed for both desktop and boot builds.

| Tested preview 5 artifact | SHA-256 |
| --- | --- |
| Desktop installer | `a9fcf57973f543c4f6ca6213e1e4fafe642f4aa9ff4204bc504e24edfdec4242` |
| Debian offline companion | `37bae9a19a37b0acb7eb6cbdf53b44a803da603c312d85dfd8f2bbd604c14b2a` |

## Repeat the test

1. Take a snapshot of a disposable guest. Install the matching desktop and offline preview packages. Choose **Unified protection** and leave background checks on. Allow the installer to finish its scanner self-test.
2. As the guest administrator, record SHA-256 hashes of the normal loader configuration, boot entry, kernel, initrd and test file. Record the boot ID. Verify the guest's standard entry boots and unlocks normally.
3. From HearthAV, choose **Offline scan → Prepare scan**. Approve it in PolicyKit. Verify preparation leaves the desktop running. Save any open work, choose **Restart and scan**, confirm and authorize.
4. At the guest's disk prompt enter the guest passphrase. Check for the read-only volume, signature count, elapsed time, progress and findings. Let the scan finish and let the summary expire automatically.
5. At the returned desktop launch HearthAV. Choose **Overview → Offline report**. Expand **Matches** and check the test path and signature. Inspect **Review** and **Coverage gaps** separately. Collapse the sections, choose **Save a private copy** and save to a new filename.
6. Check that the boot ID changed and the request in `/proc/cmdline` matches the JSON. The EFI variable `LoaderEntrySelected` should identify `hearthav-offline.conf` for this boot. Verify the return service succeeded and the normal boot hashes still match. The temporary image, boot entry, pending receipt and ready marker should be gone.

The following read-only checks assume the guest user saved the copy in their home directory with the default filename. Run these **in the guest** before restarting again.

```sh
set -eu
report=/var/lib/hearthav-offline/$(id -u)/latest.json
copy="$HOME/HearthAV-offline.json"
test "$(systemctl show -p Result --value hearthav-offline.service)" = success
test "$(stat -c '%a:%u' "$report")" = "400:$(id -u)"
test "$(stat -c '%a:%u' "$copy")" = "600:$(id -u)"
sudo cmp /run/hearthav-offline/result.json "$report"
cmp "$report" "$copy"
sha256sum "$report" "$copy"
for path in /boot/efi/loader/entries/hearthav-offline.conf /boot/efi/EFI/hearthav-offline.img \
            /var/lib/hearthav-offline/pending.json "${report%/*}/ready.json"
do
    sudo test ! -e "$path"
done
```

## Additional cases

- **Restart normally after a full scan.** Both guests selected the normal Pop!_OS entry on the next boot. The one-time request was gone. The same saved report remained readable. In the updated build, **Prepare scan** explained the restart requirement before that boot and became available afterwards.
- **Stop during a long file.** The console acknowledged **Q** before the file finished and kept ticking while the worker released it. **Enter** continued startup early.
- **Stop after a detection.** The [summary](../../../tests/qa/offline-uefi/stopped.png) and [desktop report](../../../tests/qa/offline-uefi/partial.png) retained 1,056 checked files, one EICAR match, 42 review items and four gaps. The report was marked partial. The private export was identical and the saved report survived a normal restart.
- **Skip the one-time boot.** On a copy of a prepared disk booted with separate firmware variables, the ordinary entry ran. HearthAV reported that the scan did not run and removed its temporary files.

These observations cover this virtual firmware and disk layout only. They do not establish compatibility with physical firmware, Secure Boot, another distribution or another root filesystem. Full reports can contain private paths and are excluded from this repository.
