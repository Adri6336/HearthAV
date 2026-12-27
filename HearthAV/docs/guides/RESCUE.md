# HearthAV Rescue

**Unsigned x86-64 UEFI live scanner (`HearthRescue v2`).** Rescue boots Debian Live into the Ar Lorg Dóchais interface and checks one selected `ext4`, `btrfs`, or `xfs` volume (plain, LUKS, or linear LVM) in read-only mode. It runs an 8-stage Forensic-First / ClamAV-Last pipeline (**Quick Forensic** Stages 0–6 without loading ClamAV, or **Full Deep** Stages 0–7 with ClamAV strictly last), diffs live-to-offline `V_live ↔ V_off` snapshots when launched from the desktop, and governs CPU/NVMe/battery power (`0.0 J/hr` idle overhead, low-battery auto-checkpoint). The installed OS stays shut down. You choose when to scan, stop, save and leave. Rescue performs no quarantine or repair. Because the live image is unsigned and has no Secure Boot trust chain, Secure Boot must be disabled to boot it.

![Rescue drive selection with an example volume](../images/HearthAV-Rescue.png)

## Choose how to start

| | From HearthAV | From a USB drive |
|---|---|---|
| Start | Offline scan → Prepare Rescue… → Restart into Rescue… | Choose the USB device in the UEFI boot menu |
| Requirements | Supported systemd-boot host, installed companion and Rescue package | Write the complete bootable ISO to a spare drive |
| Live environment | Bundled Debian kernel, live-boot and two SquashFS images | Same kernel, filesystems, definitions, scanner and UI |
| Report | Select **Save for HearthAV**, then restart into the installed OS | Session only, lost on shutdown or restart |
| Writes | Temporary EFI files, encrypted report slot and private host state | No report writes to the internal disk |

Use the USB route built on a separately trusted machine when you cannot trust the installed OS. A compromised host can change what it stages, read returned reports or misrepresent a result. These images have no production signing or Secure Boot trust chain. Keep security policies in place on production machines.

The desktop companion uses the same Rescue image as the USB route. The older console-only startup option is disabled. The separate `HearthAV-offline-tools-x86_64.iso` contains supplementary tools only.

## Automatic ISO creation

On an x86-64 Debian-family desktop using UEFI and systemd-boot, keep Rescue enabled during setup. The new guided installer, `./install-hearthav.sh` and `./install-hearthav.sh --install-rescue` save **`~/HearthAV-Rescue/HearthAV-Rescue-amd64.iso`** and **`HearthAV-Rescue-amd64.iso.sha256`**. Setup never selects or writes a USB drive. Preview mode and `--no-rescue` skip creation.

Allow space in your home folder for one new image, including during an update. Setup reuses a verified image when it matches the selected package. When a new version is available, setup checks the old image against its checksum before replacing it. If a file was modified or belongs to another user, move it aside and retry. The exported files remain available after uninstall.

The Rescue package includes the boot layout and the digest of the original ISO. Setup assembles the image from that layout, the installed kernel and initrd, then verifies its SHA-256 before publishing it. This step needs no Docker, network connection or administrator rights. Building the package from scratch still requires Docker. The source installer skips older local packages without a boot layout and builds a compatible package if needed.

Check your copy before use with

```sh
cd ~/HearthAV-Rescue
sha256sum -c HearthAV-Rescue-amd64.iso.sha256
```

For a manual installation of the current Debian packages, run `python3 -IB HearthAV/rescue_iso.py` from the repository root as your desktop user to create the same files. Add `--verify` for a read-only check.

## Start from the desktop

Use a compatible x86-64 UEFI system with Secure Boot off, systemd-boot and a writable GPT EFI system partition. Allow 8 GiB of RAM or more. The EFI partition needs space for the packaged kernel and initrd plus a 16 MiB margin. The preparation check calculates this for your build. Restart normally after a kernel update before preparing Rescue.

1. From the release folder, check `sha256sum -c SHA256SUMS`. The local hashes detect changes relative to the build. Obtain artifacts from a trusted source.
2. Install the matching desktop with `sh HearthAV-Setup.run` and leave Rescue enabled. If you are installing the companion packages manually, install them together with

   ```sh
   sudo apt install ./HearthAV-Offline-amd64.deb ./HearthAV-Rescue-amd64.deb
   ```

3. Open **Offline scan → Prepare Rescue…**. Read the prompt about file privacy and authorize the temporary boot entry. You can still choose **Discard preparation…**.
4. Save work in every session. Choose **Restart into Rescue…**, confirm and authorize. The helper verifies the files again and requests one startup via systemd-boot. The normal Linux entry remains the default.
5. Scan, review the findings and select **Save for HearthAV**. Wait for the saved confirmation. Only the latest report is available. Saving closes the session to further scans.
6. Choose **Restart…**, unlock the system disk as usual, then open **HearthAV → Offline scan**. Check the origin, device, time, outcome and gaps. Select **Save a private copy…** to export JSON.

## Start from USB

Choose **HearthAV-Rescue-amd64.iso**. Use a whole-image writer in raw or DD mode. Check the destination carefully because writing the image replaces the USB drive’s contents. Do not copy the ISO as an ordinary file or use a mode that only extracts the visible ISO directory. The USB and optical boot entries share the same FAT EFI partition inside the ISO. Use a spare drive of at least 1 GB. Boot its x86-64 UEFI entry with Secure Boot off in the test environment. Choose **HearthAV Rescue / Debian Live**.

The USB route requires no HearthAV installation, boot-loader modification or network. It does not automatically save findings to the host. Record the items you need before shutting down. Remove the USB after the machine turns off.

## Scan a volume

- **Select drive & mode** lists eligible partitions. Confirm the device and size, particularly on multi-disk systems. Use **Refresh** after connecting storage. Supported layouts include plain `ext4`, `btrfs`, and `xfs`, LUKS containing any of those filesystems, and simple single-PV linear LVM with or without LUKS. Leave the LVM field blank for automatic detection or enter the group and volume, such as `data/root`. Choose **Quick Forensic** (Stages 0–6: TPM/efivars/kernel checks, RawFS structural checks, anchored multi-distro provenance, `V_live ↔ V_off` cross-view diff, AI-APT persistence graph, and `HearthProbe` without loading ClamAV) or **Full Deep** (adds ClamAV strictly last in Stage 7 on the unverified remainder).
- **Unlock and scan** opens the isolated HearthAV unlock screen, with a [cryptsetup console](https://manpages.debian.org/trixie/cryptsetup-bin/cryptsetup-open.8.en.html) as a fallback. Input is hidden by default and uses the US keyboard layout. The main kiosk and scan workers never receive the passphrase. Only enter a passphrase on a system you trust.
- **Scan activity & thermal/battery strip** displays files submitted, bytes seen, elapsed time, findings, and live CPU/NVMe/battery telemetry managed by `rescue_power_therm.py` (`H10b` tri-domain PID governor, peripheral Bluetooth/HID battery exclusion, and automatic low-battery safe checkpointing before shutdown; `0.0 J/hr` idle overhead when Rescue is not running). The progress estimate uses the volume’s allocated file and byte counts when available. **Stop scan** stops new submissions and lets active file checks finish. Large archives can take time.
- **Report** separates matches, heuristic reviews, coverage gaps, forensic stage summaries, `V_live ↔ V_off` cross-view status, and recognized files. Review the retained examples. All reported paths are sanitized against NFKC/combining-mark/Pango/BiDi injection. An indicator alone does not establish infection. A cancelled or failed scan may still contain significant findings.
- **Sound** previews the First Light vocal synth cues and offers a session-only mute. Select the playing cue again to stop it. The live system uses the default ALSA device. Visual status works without audio. **F1** opens help, **F2** focuses drive selection or activity, and **F3** opens the report.

The inspected filesystem is mounted with `ro,noload,nosuid,nodev,noexec` on read-only device mappings (`ext4`/`xfs` skip journal replay as applicable; `btrfs` uses `ro,nosuid,nodev,noexec` read-only mounts). Skipping journal replay may hide recent changes on a dirty volume. The walker skips links, special files and other mounts. A separate home, EFI, boot or data volume is outside the selected filesystem. This live scanner does not inspect running memory or motherboard SPI-flash/UEFI firmware implants (flagged explicitly in the report's **Not checked** firmware boundary notice). It does not support NTFS/BitLocker, ZFS, RAID or thin LVM.

## Interpreting recognized files

Rescue runs the checks before comparing the results with the bundled [Pop!_OS and HearthAV references](OFFLINE-STARTUP.md#read-the-result). The report preserves the path, reason and SHA-256 for each recognized indicator. These counts refer to indicators, so one file can contribute several. Open the recognized groups to inspect them. Signature matches and coverage warnings stay visible.

For a desktop launch the helper derives a value from this request, the requesting account's home directory and its numeric user and group IDs. Rescue uses it to check the location and ownership of per-user HearthAV files without consulting the scanned system's account database. The boot entry contains the digest instead of the account name. This consistency check provides no authentication or secrecy. Standalone USB sessions and unsupported home layouts leave these per-user signals in **Review**.

## Boot and report boundaries

- [Debian live-boot](https://manpages.debian.org/trixie/live-boot-doc/live-boot.7.en.html) mounts the embedded Debian and Rescue filesystems and creates an ephemeral overlay. The custom media hook selects the bundled images directly. This avoids searching an unlocked system disk for a live root. The system has no configured network, persistence or swap.
- The GTK interface runs under the unprivileged `hearth` account. A separate broker accepts a fixed set of commands, verifies device identity, confines mounting to a private namespace and starts isolated scanner workers. Workers run as a separate unprivileged identity and receive open file descriptors. LVM autoactivation must be disabled. No generic shell command is accepted from GTK.
- The desktop helper stages a per-request public certificate on the EFI partition, and (when available) a bounded Tier-A live snapshot (`hearthav-<request>.vsnap` pinned via `hearthav.livesnap=<sha256>` in the one-time boot entry, optionally TPM 2.0 `TPM2_HMAC_Start`-signed via `tpm2_lsk.py`) so Rescue can diff live vs. offline views (`V_live ↔ V_off`). The private key stays under root-only permissions on the installed OS. **Save for HearthAV** locates the unique prepared EFI partition, verifies the request and certificate, encrypts the report with [OpenSSL CMS](https://docs.openssl.org/3.0/man1/openssl-cms/) and briefly remounts that EFI partition writable to replace the prepared slot. This write is separate from the scanned filesystem. Encryption protects report contents in transit. It does not prove which system created them.
- On the next normal boot the companion decrypts, checks the request and report schema, stores a private `/var/lib/hearthav-offline/<uid>/latest.json` and removes its temporary startup files, `.vsnap` snapshot slot, and key (cancellation also deletes them cleanly). A missed or invalid return has no clean verdict. Reports may contain filenames belonging to other accounts. Treat reported paths as untrusted text.
- For a failed boot, select the normal Linux entry. If collection fails, check `systemctl status hearthav-offline.service` and its journal. Preserve the pending state for diagnosis. The helper refuses to remove changed startup files.

## Distribute Rescue on GitHub

For a single bootable download, attach `HearthAV-Rescue-amd64.iso` and `RESCUE-SHA256SUMS` to a [GitHub Release](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases). Each release asset must be smaller than 2 GiB. The [repository limits](https://docs.github.com/en/repositories/working-with-files/managing-large-files/about-large-files-on-github) are 100 MiB per file through Git and 25 MiB through the browser. The complete offline definitions can exceed the Git limit on their own.

For a repository upload, build with `--github-parts` or split an existing ISO. Upload the entire resulting `github` folder, including `manifest.txt`. Each part is at most 24 MiB. The build option includes a `README.txt` with Linux reassembly instructions for people who download only that folder. Keep the original ISO and Debian package out of the commit. From the HearthAV source subdirectory, the following commands split and then reassemble an example image.

```sh
python3 -IB rescue/parts.py split ../output/rescue-new/HearthAV-Rescue-amd64.iso ../output/rescue-new/github
python3 -IB rescue/parts.py join ../output/rescue-new/github ./HearthAV-Rescue-amd64.iso
```

If the parts already exist, run only the second command. Use a new output path on a local filesystem supporting hard links. The tool verifies each part and the full SHA-256 before publishing the file. Compare the printed digest to a separately trusted checksum before writing the **reassembled ISO** to USB. The manifest alone cannot establish who built it. The same commands work for a Rescue package or setup bundle using a separate directory for each file.

## Build from source

Use a trusted Linux amd64 machine with Python 3, access to Docker, current official FreshClam databases, free disk space and network access for the Debian build. Run as a regular user. From the HearthAV source subdirectory run

```sh
python3 -IB packaging/build-rescue.py ../output/rescue-new --refresh --github-parts
python3 -IB packaging/build-offline.py ../output/rescue-new/HearthAV-Offline-amd64.deb
```

For a matched Unified release, pass `--core /path/to/staged-core` to both commands using the same [Unified core build](OFFLINE-STARTUP.md#build-and-test-without-installing) as `build-setup.py`. Both builders check the stage before recording exact program hashes and signals. Without that option, compiled core programs stay in ordinary review.

The companion build also needs a C toolchain, libclamav development headers and dpkg. Follow [the desktop build guide](../../README.md) for the matching installer. Use `--definitions DIR` to supply a trusted snapshot with one each of main, daily and bytecode in CVD or CLD form. Build into a new directory. The build uses an allowlist of sources, packages the existing code-synthesized sound bank, compiles the offline engine inside Debian, and creates the ISO and image package without attaching host devices or mounting the host EFI partition. The builder does not update the machine's boot loader.

The build compresses both live filesystems with XZ, loads most drivers after the RAM root mounts, and sizes the FAT partition from the actual boot files. The kiosk uses software rendering. The builder checks the compressed base for the UI, scanner libraries and storage tools, compares all three compressed databases to their inputs, and reads the kernel and initrd back from the FAT image. Omit `--github-parts` if you only need the ISO, package and checksum file.

The Linux base must support the [scanner’s Landlock ABI 3 requirement](../../src/offline_rescue/recovery.py). [Tiny Core 17.1’s stock x86-64 kernel configuration](https://distro.ibiblio.org/tinycorelinux/17.x/x86_64/release/src/kernel/linux-6.18.35/config-6.18.35-tinycore64) disables `CONFIG_SECURITY`, which [Landlock requires](https://github.com/torvalds/linux/blob/v6.18/security/landlock/Kconfig). Using that distribution would require a custom kernel and a separate port of the live environment.

Rebuild to refresh bundled definitions and Debian packages. Installing new host definitions alone does not refresh Rescue. This image uses Debian's ClamAV 1.4 LTS library. Its archive scanning works, but HearthAV's extra 1.5 nested-layer review callback is unavailable. The report records this engine limitation. Old definitions or an incorrect clock can cause coverage warnings.

See the [encrypted Pop!_OS retest and limitations](../archive/vm-tests/VM-RESCUE-RETEST.md) and the [original test](../archive/vm-tests/VM-RESCUE.md).
