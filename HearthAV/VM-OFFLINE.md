# Encrypted Pop!_OS offline scan test

This is a test of the [desktop startup flow](OFFLINE-STARTUP.md). The guest booted from its own encrypted disk through UEFI. HearthAV requested the one-time boot from the desktop. The scanner started before the normal root mount and continued into the installed system when it finished.

## Test system

- QEMU/KVM on x86-64 with OVMF, private firmware variables, six virtual CPUs, 12 GiB RAM and no network adapter. Only a disposable virtual disk and read-only installation media were attached.
- Pop!_OS 22.04 LTS provisioned from the recovery filesystem, kernel `6.16.3-76061603-generic`, systemd-boot 249 and an explicit `Pop_OS-current.conf` default. The GNOME test account used automatic login. Disk unlock and PolicyKit authorization were still required.
- GPT with a 1.5 GiB EFI partition and a LUKS2 partition containing LVM. The ext4 root volume included the home directory. The scan covered this volume, excluding the EFI partition and other filesystems.
- ClamAV 1.5.5 with local database 28216 and 3,628,218 signatures. The guest had a harmless EICAR test file at `/root/offline-check/eicar-test.txt`. It was never executed.

## Results on December 19, 2026

| Desktop and companion | Scan time | Files checked | GiB seen | Matches | Review | Gaps |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [Initial build](qa/offline-uefi/first-scan.png) · `f442909` | 88 min 54 s | 177,283 | 9.09 | 1 | 488 | 238 |
| [Updated build](qa/offline-uefi/complete.png) · `2eb2780` | 87 min 33 s | 177,296 | 9.11 | 1 | 488 | 238 |

Both runs went from [preparation](qa/offline-uefi/prepared.png) through [read-only inspection](qa/offline-uefi/running.png) to the [desktop](qa/offline-uefi/returned.png). The two guests had slightly different files after the installer update and cancellation test. Both returned automatically and identified the root-owned EICAR file. The [updated report](HearthAV-Offline.png) showed the Linux path and the signature `Eicar-Test-Signature`.

**Coverage was incomplete.** The final report separated the single signature match from 488 heuristic findings, with 256 review details retained. Heuristics also flagged software in this test environment, including the installer. Those observations need review and are not confirmed infections. The 238 gaps included 109 ZIP metadata limitations, 91 large binaries that received sampled static checks and two Firefox archives that hit the ClamAV time limit. For example, HearthAV's 42-entry sound bank exceeds the private-store check's 32-entry ZIP limit. The normal signature check still runs on these ZIPs.

The return service succeeded, removed both temporary EFI files and cleared the pending records. The normal loader, entry, kernel, initrd and test file retained their original hashes. For the updated run the in-memory report, saved report and private copy were byte-identical at 141,268 bytes with SHA-256 `218a361ae017e514abc2ca350cf29f373bc20f8ed3578db35ad52aeb79d91121`.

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
- **Stop after a detection.** The [summary](qa/offline-uefi/stopped.png) and [desktop report](qa/offline-uefi/partial.png) retained 1,056 checked files, one EICAR match, 42 review items and four gaps. The report was marked partial. The private export was identical and the saved report survived a normal restart.
- **Skip the one-time boot.** On a copy of a prepared disk booted with separate firmware variables, the ordinary entry ran. HearthAV reported that the scan did not run and removed its temporary files.

These observations cover this virtual firmware and disk layout only. They do not establish compatibility with physical firmware, Secure Boot, another distribution or another root filesystem. Full reports can contain private paths and are excluded from this repository.
