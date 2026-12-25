# HearthAV Rescue preview 2 on encrypted Pop!_OS

This retest used the same [Pop!_OS fixture](VM-RESCUE.md#test-fixture) as the first Rescue run. I provisioned a fresh install from the pinned System76 image. A new installation can differ in generated files and timestamps. The Debian Live guest used ClamAV 1.4.6, database 28216 and 3,628,218 signatures in both runs. No guest had a network adapter.

## Investigation of the original report

I checked the SHA-256 of the [original report](VM-RESCUE.md#full-scan-and-report-return) before comparing its 88 individual review entries against independent installation inputs. The 88 entries describe **49 files**. I found byte-for-byte matches for 46 of them.

| Source | Files | Review items | Check |
|---|---:|---:|---|
| Per-user HearthAV desktop | 13 | 40 | Source bytes from `d5170ec` |
| Unified `hearthd` and `hearth-scan-worker` | 2 | 6 | Binaries from the verified build stage |
| Distribution and package files | 30 | 38 | Pinned Pop!_OS installation image |
| OpenSSH `ssh-keysign` | 1 | 1 | Same image bytes, but privileged mode `4755` on the installed system |
| Manual-page index and package status databases | 3 | 3 | Different bytes from the installer versions |

The older Rescue image recognized its system-installed runtime but lacked an account binding for desktop files. It also lacked reference entries for compiled core programs. The distribution index used different static inspection settings from the offline workers and omitted several installation files. Preview 2 records the complete offline review reasons with each reference and adds the [account and build checks](../../guides/RESCUE.md#interpreting-recognized-files).

I replayed both scanners against **59 files** from the pinned ISO. These include the 31 distribution files with matching review hashes and 28 files with inspection gaps matched by path and size. The old report had no content hash for some gap-only files. Every one of the 47 earlier static signals survived on these identical inputs. The full pass added three signals across the 32-bit and 64-bit Gallium libraries. The rebuilt index retained every prior path and reason.

### Where the 32 coverage warnings came from

| Original warnings | Evidence and change |
|---:|---|
| 26 | ELF or MZ binaries totaling 1,967,492,473 bytes. After the usual eight windows, the binary rules now read all bytes up to 256 MiB. If the second pass fails, the sampling warning and original indicators remain. HearthProbe still has separate parser budgets. |
| 4 | Two firmware archives, `vxge/X3fw.ncf` and `vxge/X3fw-pxe.ncf`, each produced both a directory warning and an encryption warning. Rescue now checks the visible member names against the local headers and reports the unreadable contents once per archive. |
| 1 | The installed Rescue `initrd.img` exceeds the 256 MiB signature limit. The initial heuristic sample cannot establish a complete verdict. |
| 1 | The Debian LTS engine lacks the additional 1.5 nested-layer review callback. Ordinary ClamAV archive scanning remains enabled. |

## Full desktop launch and return

I installed the updated desktop through the graphical Unified installer, installed both Debian packages and used **Offline scan → Prepare Rescue… → Restart into Rescue…**. PolicyKit requested authorization separately for preparation and restart. On the [drive screen](../../../tests/qa/rescue/preview2-selection.png) I selected the 42.5 GiB LUKS partition, entered the passphrase at the native prompt and let the [six workers](../../../tests/qa/rescue/preview2-activity-final.png) finish. The guest had six vCPUs and 12 GiB of RAM.

| Metric | [Original](VM-RESCUE.md) | [Retest](../../../tests/qa/rescue/preview2-complete.png) |
|---|---:|---:|
| Nonempty files submitted | 177,306 | 177,304 |
| Bytes seen | 10,244,573,243 | 10,244,552,818 |
| Elapsed, including disk unlock | 19 min 11 s | 19 min 55 s |
| EICAR matches | 1 | 1 |
| [Review items](../../../tests/qa/rescue/preview2-reviews.png) | 88 | 4 |
| [Coverage warnings](../../../tests/qa/rescue/preview2-gaps.png) | 32 | 4 |
| Recognized distribution indicators | 378 | 419 |
| [Recognized HearthAV indicators](../../../tests/qa/rescue/preview2-recognized.png) | 32 | 78 |
| All heuristic indicators | 498 | 501 |

On 20 December 2026 the report recorded 02:35:35–02:55:30 UTC. The walk completed with incomplete coverage. It counted 10,294 empty files, 29,272 symlinks and 12 special entries separately. The retest took 44 seconds longer. A second VM and disk comparisons used the same host during part of this run, so timing differences cannot be attributed to a single change.

Comparing the two reports by path and reason, including duplicate counts, preserved **all 498 previous indicators**. Of the 88 originally queued for review, 46 now appear with the matching HearthAV build and 38 with the exact Pop!_OS image files. The four remaining entries stayed in review. The 26 binary sampling warnings and two ZIP metadata warnings were resolved. Both unreadable payloads, the oversized image and the engine limitation are still disclosed.

### Why four reviews remain

I checked the four files again on the returned guest. Their hashes still matched the retest report.

- `/usr/lib/openssh/ssh-keysign` matched the distribution bytes. A binary string check flagged an SSH private-key path in read-only data. Its set-user-ID permission warrants retaining the review.
- `/var/lib/dpkg/status` and `status-old` each triggered a download-and-execution rule. The relevant words appeared across 16 package records in each 512 KiB sample. No individual record contained both parts.
- `/var/cache/man/index.db` combined unrelated names of system calls, credential paths and network utilities in a searchable manual index. The same pattern appeared on the installer.

These results are consistent with benign use on the test machine. A mutable database or a privileged program on another system still merits inspection. There is no filename or directory exclusion for these files.

### Return and export

![Saved Rescue report as shown by HearthAV on Pop!_OS](../../../tests/qa/rescue/preview2-returned-report.png)

After [Save for HearthAV](../../../tests/qa/rescue/preview2-saved.png), a read-only copy of the guest EFI partition contained a 116,121-byte CMS authenticated envelope using AES-256-GCM. Searches for the fixture filename and report markers found no plaintext matches. The guest restarted through its normal LUKS prompt. The return service exited successfully. The loader configuration, normal entry, kernel, initramfs and EICAR file retained their original hashes. The temporary entry, image, kernel, report slot, private key, request markers and one-time firmware variable were gone.

Opening the offline report from Overview showed the [same EICAR signature and path](../../../tests/qa/rescue/preview2-desktop-match.png). The installed report was 115,553 bytes, mode `0400`, owned by the requesting account. **Save a private copy…** wrote a byte-identical export with mode `0600`. Its SHA-256 was `a13b3a9b151c1619d9225cf6a846979ede68e14b4f27074cff1cec93a2b1169d`.

The local preview folder contains the private report and a 120-row comparison of every original review and gap. In that CSV, `reference` means a recognized distribution indicator and `sources` means a recognized HearthAV indicator. The ISO replay columns describe the independent static comparison. An empty hash field means that the report did not record a digest for that entry.

## USB and small-screen check

I booted the same release as a virtual USB device with fresh OVMF variables, four vCPUs and 8 GiB RAM. The disk was a byte-identical copy of the read-only target in the desktop test. Both the 1440 × 900 one-time launch and the 1024 × 768 [USB session](../../../tests/qa/rescue/preview2-usb-ready.png) left the extra 22 pixels at the right of the badge. The shortcut labels stayed on one line.

I unlocked LUKS and deliberately stopped the USB scan early. After the workers finished their active checks the [partial report](../../../tests/qa/rescue/preview2-usb-partial.png) held 2,388 files checked, zero matches, zero review items and the LTS callback gap. It never reached the EICAR path. It had no host save button and warned about losing the report at shutdown. Whole-disk comparison before and after this exercise found no changes across the 44 GiB virtual disk.

## Build and regression checks

The desktop installer, offline companion `4.1.0~preview7` and Rescue `4.1.0~preview2` shared the same staged Unified core. The ISO passed `sgdisk -v`. Independent extraction from the USB EFI partition and the Rescue package produced byte-identical kernels and initramfs files.

All 217 tests passed from the application source directory.

```sh
python3 -B -m unittest test_alloy test_recovery test_offline_parallel test_rescue \
  test_setup_desktop test_inspection test_archive_stores test_hearthprobe \
  test_offline_reader test_preservation test_intake test_mountpolicy test_core_guard \
  test_verifier_status
```

These checks cover signals outside the old sample windows, partial reads, malformed archive metadata, mismatched accounts, ownership, permissions, links, extended attributes, changed contents, additional reasons, signature matches and errors. They do not measure detection rates against live malware or establish compatibility with physical hardware.

### Local unsigned build hashes

```text
d0c01dc0c2b83dec67bbe270e9237997446a1ed73eee9ea9603642dc297e710f  HearthAV-Offline-amd64.deb
788d13fb916cb18915a474086b9f6a8cc425a9f20fc01c09608e77449d0f54bb  HearthAV-Rescue-amd64.deb
a24ee50d0a33532100f42450480412f847c498349ced86c873439b23a1b48ca8  HearthAV-Rescue-amd64.iso
96e167774efd864c15f62953fa4f1912667618e2f4505d1fe29d145220a00184  HearthAV-Setup.run
```
