# Release build and package transition journal

Started 2026-12-19 on the working tree based on `25a79b0`. The local host is Pop!_OS 22.04 x86-64. All builds, extracted artifacts and package databases in these checks are disposable. The milestones below cover package files and installation data. Guest service and reboot evidence belongs to the separate VM results.

## Observations before changes

- **R2, medium.** Two full runs of `build-release.sh` from the same working sources with one verified Unified stage reproduced the guided installer, desktop Debian package, offline Debian package and Linux source archive. The setup SHA-256 was `dc522124319adbf4dd6415eb2e5073814618edcc897d5e9e19410f45bbb261f1`. The two supplementary ISOs differed at 75 byte positions in the volume and directory metadata. The 17-second shift tracked the build clock. The packaged `genisoimage` had no option for fixed volume and file timestamps. Acceptance requires identical ISO bytes across different build times, a valid filesystem and matching extracted content.
- **R3, medium.** A direct offline build made under umask 002 had a group-writable package root entry (0775), while the full builder's umask 022 gave 0755. `dpkg-deb -c` showed no other change and the extracted files compared equal. This is inconsistent package metadata. It does not establish that dpkg changed a live filesystem's root. Require byte-identical artifacts with a 0755 root entry under both umasks.
- **R4, publication gate.** Both the installed preview and revised packages still use the same version strings. A same-version unpack exercises replacement but cannot prove an automatic versioned upgrade will be offered. Allocate distinct candidate versions before release. The release script copies tracked files. Include new source and tests in the candidate commit before finalizing the archive.

## Package transitions

The cached 4.0.0 package matched its own manifest and the signature checked against that checkout's key. The cached prior core matched the four programs, two units and relevant sysusers line embedded in the old signed setup. This does not independently authenticate the original publishers. All packages were checked for unexpected maintainer scripts and triggers before unpacking.

The restricted environment could not represent root ownership and dpkg rejected the first unpack. The same test as an unprivileged host user with a new temporary dpkg root passed. The six states were 4.0 desktop alone, previous preview pair, revised preview pair, previous pair, revised pair, then core removal and 4.0 desktop restoration. At each step files, modes and symlinks matched a clean extraction and the local state fixture survived. No service ran in this test.

## Corrections and regression evidence

- **R2.** `build-offline.py` now uses `xorriso` with the release epoch for the volume, all directory records and file timestamps. The unchanged old ISO payloads matched each other when extracted. The revised image passed `isovfy` and the [release media regression](../../HearthAV/core/tests/offline_release.py) compared all 14 files, internal checksums and execution bits against the runtime and release sources. The ISO is a supplemental data image. It cannot boot a guest.
- **R3.** Set the package staging root explicitly to 0755 before calling dpkg. A direct rebuild from the original source failed the new equality check. Two full revised builds plus two direct builds under umasks 002 and 077 with a different timezone reproduced the same companion and ISO. The tests used xorriso 1.5.4 and the same compiler and dependency versions throughout. Different toolchains can still change outputs.
- **R4.** The 4.0 baseline and same-version replacement cycle also passed for packages built alongside the first revised installer (`c9aa392e…`). An ephemeral test key in a disposable copy checked all 23 manifest entries before and after extraction. A different key pin and individual changes to the manifest, signature, setup and ISO were rejected. No production release was signed.
- **R5, packaging.** The worker test imports `research/benchmarks/audit_controls.py`. The original archive builder included the tracked test but omitted its dependency. A projected tracked tree in a separate temporary Git repository reproduced `ModuleNotFoundError: audit_controls`. The corrected builder adds just that module when the test is tracked. It rejected an intentionally incomplete index. The extracted worker test passed its descriptor checks and both package samples. A tracked marker file beside the dependency was excluded. These checks used no changes to the working repository index.

## Offline guest evidence

The unprivileged QEMU/KVM guests used 2 vCPUs, 5,000 MiB of RAM, no network or shared host filesystem, a fresh initramfs, a synthetic read-only ext4 volume and locally built companions. ClamAV 1.5.5 loaded daily 28216 with 3,628,218 signatures. These are direct-kernel boots into the offline scanner. EFI files and handoff to the next normal boot are simulated in guest memory. The host boot loader is never involved.

| Pop!_OS kernel | Landlock ABI | Input | Expected and observed result |
| --- | ---: | --- | --- |
| 6.17.9-76061709-generic and 7.2.15-76070215-generic | 7 and 10 | Earlier companion, one text file | One submission, no matches, reviews or gaps |
| 6.17.9-76061709-generic | 7 | Candidate 2 companion, text, EICAR, zipped EICAR, interrupted gzip | Four submissions, two EICAR matches, one gzip gap and no reviews |
| 7.2.15-76070215-generic | 10 | Candidate 2 companion, text, EICAR, zipped EICAR, interrupted gzip | Four submissions, matches on both EICAR wrappers, one gap on the interrupted gzip and no reviews |

In each guest the report matched the current request, had the expected owner and mode 0400 after handoff, and the temporary startup artifacts were removed. The image checksum before and after boot was identical. The test uses non-executable controls and only checks these cases.

## Candidate 2 and the systemd follow-up

Candidate 2 used a fresh Unified stage after the kernel and file-identity fixes. Two full builds reproduced the same output tree, including setup `1bc27c9a486b0d09be94449e42eeca48d440634df7dc01600fa13cd789323db7`. Its six dpkg transitions, package root checks, ISO extraction, direct companion rebuild with umask 002 and disposable signature tests passed. All 28 self-recognition digests in the companion matched the staged files. Only the `hearthd` and `deception.py` entries changed from the previous candidate. [The desktop VM journal](vm-lifecycle.md) records VM3, the subsequent Debian and Ubuntu boot-order finding that required another candidate.

## Candidate 3 release checks before VM4

Two full builds from the stage containing the corrected `hearthd.service` produced identical output trees. The installer matched the separately built VM input. Only the service unit and its checksum manifest changed inside the core package compared with candidate 2. All seven pinned installer components matched the corresponding package content, with the expected single-user line selected from the sysusers file. The desktop package, offline companion and ISO were byte-identical to candidate 2. The offline guest results above therefore cover these same media. No further offline boot was run for this unit-only revision.

- The [paired release tests](../../HearthAV/core/tests/release.py) passed the inventory, ELF hardening, feed and network policy controls, confined worker and disposable bundle signing checks.
- Both six-stage [dpkg sequences](../../HearthAV/core/tests/upgrade.py) passed. One used the original preview pair as the intermediate build and the other used candidate 2. Both exercised candidate 3, rollback, re-upgrade and restoration to the 4.0 desktop alone.
- All 23 entries verified with an ephemeral test key in a disposable directory before and after archive extraction. The verifier rejected a different key pin and separate modifications to the manifest, signature, installer and ISO.
- The extracted projected release passed the offline media checks, including a direct companion and ISO rebuild, and the confined worker tests on both 450-file samples. The archive includes extra test files when they are tracked, so its own digest changes.

The superseded candidate 3 core package was `d0b93c78858723b0967292843a25907a3bb5f1116d4ccfd784bf88196a8be3d0`. Its tracked-file source archive was `7f7db74f4039c933c37cac4b663c2e36eacec2f25d281444a329de9a93ef1a20`.

## Candidate 4 follow-up for the optional journal socket

[VM4](vm-lifecycle.md) applies to the separate core package. The guided installer excludes the optional metadata socket. A recursive comparison of staged `usr` trees showed only changes to `hearth-journal.socket` and the core checksum inventory. The guided installer, desktop package, companion and ISO matched candidate 3 byte for byte. The earlier offline guest results apply to this companion. The optional socket ordering does not affect that scan, and no further offline boot was needed.

- **Negative checks.** The updated paired release test stopped on the candidate 3 package with `Outdated unit: hearth-journal.socket`. Feeding the older candidate 2 daemon unit into the setup builder separately raised `Staged hearthd.service differs from source` before creating a setup file.
- **Retest.** The candidate 4 pair passed the unit comparisons, inventory checks, ELF checks, policy and feed controls, confined worker and disposable bundle signing checks. The six-stage isolated dpkg install, replacement, rollback and restore test passed with candidates 3 and 4 as the previous and revised pairs. These tests cover package content. The guest journal records service behavior.
- **Rebuild.** Two independent, low-priority release builds using the same stage 4 core produced byte-identical output trees. Both included the updated desktop and VM documentation.
- **Manifest.** A disposable test key verified all 23 entries before and after extraction. The verifier rejected the wrong key pin and four independent changes to the signed content.

| Artifact | SHA-256 of candidate 4 |
| --- | --- |
| Guided setup | `c77c9437a52b6964a3d885c59284c987d7ddf363e1e4e6c3f9a9091fc9638bdf` |
| Desktop package | `52d1755aa73407fe7c2367ffd99c74fa8ee9429b3d697509f570c1fc33648aa5` |
| Core package | `a06c9ca3e1c6fc2b898af62d9279a83e50acb8ed21a56a7929ffbe5d5ec9e877` |
| Offline companion | `dc685ceccbfea8d147954fcf751569a0609483115ba1ba903883d07c86bfe5e9` |
| Supplementary ISO | `f2719e2dc836f632c33ff78d239c7c275ab32ec9ec9dae4b25af7e2e8c06fd9c` |
| Source archive, tracked files only | `eb4b5deba556838f8a70a6ac322954854ec23ff0d2218d3a12eff05f4d7ce69d` |

The archive hash identifies the tested snapshot. Adding new tests or updating documentation changes the archive. A separate projected checkout included the four new Python and worker regressions, the media test and the external sampling module. Its installer, two Debian payloads in the archive and ISO matched the tracked-file builds. The extracted candidate 4 archive passed the media checks and reproduced candidate 3’s confined-worker counts and corpus hashes across 900 package files. Rebuild after committing the release inventory, then verify the actual candidate before signing. None of these hashes is a production signature.

## Candidate 5 after the Fedora Python warning

[VM6](vm-lifecycle.md) changed two Python modules. The optional core and units are identical to candidate 4. The revised offline companion differs in the runtime copy of `hearthprobe_deobfuscate.py` and its source index. Two independent release builds using the verified stage 4 core produced identical output trees. The installer exactly matched the guest test input.

- **Paired release.** The unit, inventory, ELF, policy, feed and confined worker checks passed. All 28 entries in the offline source index matched the corresponding files. The disposable 23-entry signature and extraction checks passed again. The wrong key pin and four changes to signed content were rejected.
- **Projected archive.** A separate checkout containing the new regression tests produced the same installer, desktop package, companion and ISO. The extracted source passed all 17 scanner tests on Python 3.10 with `FutureWarning` promoted to an exception. This local control complements the Fedora guest result. The offline media test matched the ISO to the companion and sources and reproduced both media under a different umask and timezone. The extracted confined worker reproduced candidate 4’s counts and fingerprints across 900 package files.
- **Upgrade and rollback.** Both six-stage dpkg sequences passed in temporary roots using the original preview pair and candidate 4 respectively as the previous build. Each began with the 4.0 desktop, installed the previous pair, applied candidate 5, rolled back, reapplied candidate 5 and restored the 4.0 desktop alone. The saved state fixture survived.
- **Offline guests.** The changed companion booted again in fresh KVM guests on Pop!_OS kernels 6.17.9-76061709-generic (Landlock ABI 7) and 7.2.15-76070215-generic (ABI 10). Both read-only scans completed with four submissions, exactly the plain and zipped EICAR detections, one expected incomplete gzip gap and zero reviews. Both passed private report handoff, cleanup and disk checksum verification.

| Artifact | SHA-256 of candidate 5 |
| --- | --- |
| Guided setup | `6c2e8215ab53d9e7437feaab1a4d2710ce4c63ff19b813f8062b230c1ea17827` |
| Desktop package | `ae65c9acaf4412d93d7f39c62b04747486a4ed049675c13acfa43487543419e2` |
| Core package | `a06c9ca3e1c6fc2b898af62d9279a83e50acb8ed21a56a7929ffbe5d5ec9e877` |
| Offline companion | `4250292ec7dd231a726193500b52b4e5edb09b4c3ba2d4ee8c132de1313df463` |
| Supplementary ISO | `e638667212b9f5808f8a376c6debcd3affac14e0e3e759fa73033c2180573632` |
| Source archive, tracked files only | `d4fb449b76e200b88acf564c4d3086cdaa1b0477c173987b162cf61947cac475` |

These identifiers apply only to this local build. The signed downloads predate the candidate.

## Candidate 6 after the Debian archive check

[VM7](vm-lifecycle.md) traced a false incomplete result to the TAR identifier in a Python source file. Comparing the candidate 5 and 6 desktop packages showed changes only to `hearthprobe_containers.py` and its digest in `integrity.json`. The offline companion changed the same module and its source index. The optional core stayed at stage 4.

- **Rebuild and package checks.** Two independent builds produced identical trees. Both installers matched the VM test input. The paired release checks, all 28 offline source digests and the disposable 23-entry signature tests passed. Verification after extraction succeeded. A wrong key pin and independent changes to the manifest, signature, setup and ISO were rejected.
- **Archive and scanner.** A separate checkout with the new regression tests reproduced the installer, desktop package, companion and ISO. The extracted archive passed all 18 scanner tests with `FutureWarning` treated as an error. The new test distinguished plain text from embedded GNU and USTAR members and retained incomplete results for truncated members and a damaged size field. The confined worker reproduced candidate 5’s results and fingerprints for both 450-file samples. ISO contents and modes matched, and a direct rebuild reproduced both media under a different timezone and umask.
- **Package transitions.** Both six-stage dpkg sequences passed in temporary roots, starting with the 4.0 desktop and using the original preview and candidate 5 respectively as the intermediate pair. Upgrading to candidate 6, rolling back, reapplying candidate 6, removing the core and restoring the 4.0 desktop preserved the state fixture. Files, permissions and symlinks matched clean extractions.
- **Offline guests.** Fresh KVM boots of the revised companion completed on Pop!_OS kernels 6.17.9 and 7.2.15 (Landlock ABIs 7 and 10). Each submitted four files, detected only the plain and zipped EICAR controls, flagged one expected incomplete gzip and raised no reviews. The private report handoff and temporary file cleanup passed. Both read-only disk checksums were unchanged.

| Artifact | SHA-256 of candidate 6 |
| --- | --- |
| Guided setup | `544786fedb1c1e5075a74cc8c660d634b1d3da23864077a6ed44351629db5e14` |
| Desktop package | `0071231fb20471ac9846abf91bc37d04a81453912f1a44040ee6cd70842a14a8` |
| Core package | `a06c9ca3e1c6fc2b898af62d9279a83e50acb8ed21a56a7929ffbe5d5ec9e877` |
| Offline companion | `db56f866b94542fd415f503f084e213699b0e9c2364733b798c1e308b6423af7` |
| Supplementary ISO | `9d6879749ee5d2c0567000d514b8a96f15a1bc8eb58fd62f76135a51972d6293` |
| Source archive, tracked files only | `7eddf3c5cb26ad4822b5c776811127fd7706e98d70c112b9dccb124298719cd1` |

These identifiers describe the local unsigned build. The release archive must be rebuilt and verified against the intended tracked inventory before signing.

## Reproduction

On a trusted build machine, start at the project root with the [release prerequisites](../../HearthAV/VERIFY.md), including `xorriso`. Use a matching, verified Unified stage and run under an ordinary account. Include the untracked test sources and external dependency in a release commit before testing the distributable archive. Run the same commands against that snapshot. These commands generate local unsigned artifacts.

```sh
work=$(mktemp -d)
python3 -IB HearthAV/build-core.py --unified --deb "$work/core"
bash build-release.sh "$work/one" "$work/core"
bash build-release.sh "$work/two" "$work/core"
diff -qr "$work/one" "$work/two"
python3 -IB HearthAV/core/tests/offline_release.py "$work/one" "$work/core"
mkdir "$work/pair"
cp "$work/one"/HearthAV/hearthav_*.deb "$work/core"/hearthav-core_*.deb "$work/pair/"
python3 -IB HearthAV/core/tests/release.py "$work/pair"
python3 -IB HearthAV/core/tests/upgrade.py "$old_desktop_deb" "$previous_pair" "$work/pair"
```

The last test requires the independently verified 4.0 package path in `old_desktop_deb` and a directory with the previous desktop and core packages in `previous_pair`. The release test uses temporary test keys only. For the [offline guest](../../HearthAV/offline_boot/test-vm.sh), prepare the [kernel, QEMU and boot prerequisites](../../HearthAV/OFFLINE-STARTUP.md). Supply a readable matching kernel image in `kernel` and its Linux release in `version`. Omit `--kvm` to use emulation.

```sh
bash HearthAV/offline_boot/test-vm.sh "$work/one/HearthAV-Offline-amd64.deb" "$kernel" "$version" --kvm
bash HearthAV/offline_boot/test-vm.sh "$work/one/HearthAV-Offline-amd64.deb" "$kernel" "$version" --kvm --controls
```
