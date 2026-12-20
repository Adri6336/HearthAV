# HearthAV for Linux

HearthAV checks downloads and other files for possible threats. It tells you what it found and lets you decide what to do. Your files stay on your computer.

**Development preview for disposable test systems.** The [source audit](research/reports/hearth-audit.md) found a failing GTK self-test in the historical signed `HearthAV-Setup.run`. The checked-in installer, archive, packages and offline media predate these fixes. Use a [fresh build from trusted source](HearthAV/VERIFY.md#build-the-release-files) for testing. A local build is unsigned and still reports `4.1.0~rc2~dev6.2`. Compare exact hashes when identifying a build.

Already running the 4.0 or dev6.1 system package? Follow the [system upgrade instructions](HearthAV/README.md#installation-and-rebuild). The guided installer keeps system installations separate.

The [Ar Lorg Dóchais interface](HearthAV/DESIGN-AUDIT.md) is shown below. The [earlier audit](research/reports/preview-audit.md) and [VM and release checks](research/reports/vm-lifecycle.md) cover earlier candidates.

## Install the preview

Use **HearthAV-Setup.run from the new build directory**. You’ll need internet access during setup. Check [which systems and kernels passed](HearthAV/README.md#tested-linux-systems) first. Debian 12 with Linux 6.1 and Ubuntu 22.04 with Linux 5.15 lack a required scanner safety feature.

1. **On a Steam Deck**, choose **Steam → Power → Switch to Desktop** first. On other computers, start from your usual desktop.
2. **Open the folder with the installer.** Right-click the installer, choose **Properties → Permissions** and allow it to run as a program. Open it and choose **Run**. Only run a copy from a source you trust.
3. **Choose your protection.** Check the Linux name at the top. For most people, leave the recommended settings on. Select **Install HearthAV**. Linux may ask for your password more than once to install software and start services.
4. **Wait for the scanner test.** The first download can take several minutes. When the test passes, choose **Open HearthAV**. Later, look for **HearthAV** in your applications menu.

![Ar Lorg Dóchais setup for Pop!_OS with Unified protection and background checks selected](HearthAV/HearthAV-Setup.png)

| Choice | What it does |
| --- | --- |
| **Unified protection** | Recommended on supported 64-bit Intel and AMD PCs. Includes file scanning, extra checks for new programs and a system service that watches for suspicious activity. Your version of Linux determines how much the service can see. |
| **File scanner** | Checks files without installing the system monitoring service. Leave background checks off to scan only when you choose. |
| **Check files in the background when I sign in** | Starts immediately and runs even after you close the window. Checks common folders such as Downloads. |
| **Add a shortcut in ~/Desktop** | Available when you control an existing `~/Desktop` directory. Some desktops hide icons. |

On **SteamOS**, setup leaves the system image unchanged. The offline scanner can read and change files in your home folder for scanning, quarantine and restore. A separate updater goes online for threat lists. Background monitoring and the unified core are unavailable there.

The installer keeps your current firewall rules. It won’t automatically lock files, quarantine downloads or block programs. If you switch from Unified protection to File scanner later, it removes HearthAV’s own service and any firewall rules you added through HearthAV.

On native Linux, setup can create decoy files in your home even when you choose manual scanning. The monitor can watch these files and open local listeners while running. Use `hearthav decoy status` to check coverage. SteamOS skips this feature.

If the file opens as text, right-click an empty spot in its folder, choose **Open in Terminal** and paste this one line. Press Enter.

```sh
sh HearthAV-Setup.run
```

From the new build directory, `sh HearthAV/install.sh --check` previews the plan. This launcher rejects an adjacent installer whose recorded build inputs are missing or differ from the source. Start as your usual user, without `sudo`.

## Your first scan

Choose **Quick scan** to check Downloads, Desktop and `~/.local/bin` where available. To check a specific download before opening it, choose **Scan a file…**. Use **Scan a folder…** for Documents or another folder.

Quick scan and the monitor read folder locations from `~/.config/user-dirs.dirs`, even if you set a different `XDG_CONFIG_HOME`. Check the monitor’s actual targets in **Advanced** or with `hearthav status`. If you move a folder, scan its new location manually until the monitor shows it. See [Choose what to check](HearthAV/README.md#choose-what-to-check).

![HearthAV Overview with three scan choices and background checks off](HearthAV/HearthAV-preview.png)

| What you see | What to do |
| --- | --- |
| **Manual scans only** | You choose when to scan. On Ubuntu, Debian and Fedora Workstation, choose **Start watching** to check for changes while this window stays open. To start checks at sign-in, reopen setup and choose **Update or change**. |
| **No new warnings** | Nothing new was flagged in the files checked. A scan can miss threats. Keep your system updated and back up important files. |
| **Something needs review** | Leave the file closed. Choose **See results** and select the warning in **Activity** for advice. |
| **Scan incomplete** | Check **Activity** for files HearthAV couldn’t fully read. They may be too large, locked or password-protected. |

## Review copied Bash commands

On 64-bit Intel and AMD computers, turn on **Protection → Bash inspector** and choose **Save settings**. It’s off by default. Try copying `ls -la` to see the drawer slide in from the right.

HearthAV tries to clear the active clipboard while it checks a recognized command locally. It never runs the command. **Close and Copy** requests the original text, including hidden characters and line breaks. Using it while the spinner runs skips the review. **Close and Discard** dismisses the review without copying. Check the drawer for a failed clear or an unconfirmed copy. A newer selection takes precedence.

![HearthAV flags a command that would download and run code with administrator privileges](HearthAV/HearthAV-Bash.png)

The installed inspector checks copies across apps, even with the main window closed, on X11 and Wayland desktops with clipboard-manager support. If **Protection** offers **Install GNOME extension**, use it, sign out and back in, then enable **HearthAV Bash inspector** in GNOME Extensions. A fast paste can get ahead of the check, and clipboard managers may retain a copy. See [setup and limits](HearthAV/PROTECTION.md#bash-inspector).

## Sounds and offline scanning

**First Light** is the default voice for the Ar Lorg Dóchais desktop. Open **Protection → Notification sounds** to preview 21 cues, change banks or choose **Silent**. [See the sound controls](HearthAV/HearthAV-Sounds.png).

**[HearthAV Rescue](HearthAV/RESCUE.md)** is the graphical Debian Live scanner. Start it from a UEFI USB drive or choose **Offline scan → Prepare Rescue…** with the companion and live image packages installed. Choose one Linux volume, unlock LUKS when prompted and review the read-only scan. Desktop launches can return an encrypted report. This unsigned preview is for test systems. See the [encrypted Pop!_OS retest and findings](HearthAV/VM-RESCUE-RETEST.md).

**Offline scan** can start a one-time, read-only check of the ext4 system volume from a supported Linux desktop. It needs the offline companion from the same build on a compatible systemd-boot test machine. [Check compatibility and follow the startup guide](HearthAV/OFFLINE-STARTUP.md) before preparing a scan. After startup, open **Offline scan** to see findings, gaps and the saved report. [See the encrypted Pop!_OS VM test and screenshots](HearthAV/VM-OFFLINE.md).

## What HearthAV inspects (`HearthProbe` default engine)

[HearthProbe](HearthAV/hearthprobe.py) supplements ClamAV signatures in the [Python scanner](HearthAV/scanner.py). The optional [Rust scan worker](HearthAV/core/bins/hearth-scan-worker/src/main.rs) uses the [Rust probe library](HearthAV/core/crates/hearth-probe/src/lib.rs) and YARA-X. That library forbids unsafe Rust. The worker also calls native system interfaces. Each engine has its own limits and rules.

| Component | What it checks |
| --- | --- |
| Files and archives | Filenames, sampled content, embedded formats and bounded extraction of supported archives. A large or unsupported input can produce a coverage warning. |
| Scripts and binaries | Encoded text, combinations of script operations, binary structure and bytecode. Two operations can occur in separate parts of a legitimate program. A review alone cannot establish intent or execution. |
| Background monitoring | [File activity](HearthAV/monitor.py) and, when available, [process and network observations](HearthAV/core/crates/hearth-fusion/src/lib.rs). Visibility depends on the installation, kernel and policy. Scores help prioritize review. They have no established field probability of compromise. |
| Early warnings | [Decoy files and local listeners](HearthAV/deception.py) where the account and service policy allow them. For example, the [system monitor unit](HearthAV/system/hearthav-monitor@.service) restricts socket families to Unix sockets. A TCP listener cannot be assumed. |

See [inspection limits](HearthAV/INSPECTION.md) for how to interpret a review, match or incomplete scan.

### What has been measured

The [source audit](research/reports/hearth-audit.md) used three disjoint samples of 900 installed package files. The Python scanner raised 12 reviews and the optional Rust worker raised 15. Each reported four incomplete scans. No signatures matched these files. These counts illustrate potential review workload on one host. See the [sample results](research/benchmarks/hearth-packages.json) for the tested revisions.

The [earlier research report](research/RESEARCH_REPORT.md) covers different builds and a separate 2,693-file suite with 129 inert synthetic examples, 40 lookalikes, 2,500 local system files and 24 parser stress cases. Its results cannot establish sensitivity to current threats, a field false-positive rate or a ranking against other products. See the [validation roadmap](research/FUTURE_TESTS.md).

## Updates and removal

HearthAV gets new threat lists automatically. On SteamOS, open the app while online to let it check. The scanner engine needs separate updates.

Keep the ClamAV engine up to date through your Linux software manager. On SteamOS, rerun a trusted installer and choose **Update or change** to rebuild the separate scanner with the packages available from Debian. To update HearthAV itself, close the app and use the new installer.

To uninstall, open the installer, choose **Remove…** and then **Remove HearthAV**. Your history, quarantined files and downloaded software stay on your computer. [See exactly what stays](HearthAV/README.md#update-or-remove-the-preview).

## If you get a warning

Keep the file closed while you investigate. **Quarantine…** moves an eligible file into a private folder. It can’t stop a program that is already running. If you’re unsure, choose **Investigate** and ask someone you trust for help. Only use **Mark safe…** after checking the warning independently.

Open **Quick guide** in the app for help or read the [desktop guide](HearthAV/README.md) for restoring files, checking updates, fixing setup problems and removing HearthAV.

## Historical signed files

The files below are retained for comparison. The original signature applies only to those exact bytes. [Verify the signed checksums](HearthAV/VERIFY.md) with the [checksum list](SHA256SUMS), [signature](SHA256SUMS.sig) and [public key](HearthAV-release.pem). Obtain the key fingerprint independently.

| Historical download | Contents |
| --- | --- |
| [HearthAV-Setup.run](HearthAV-Setup.run) | Previous guided installer with a failing desktop probe. |
| [Linux x86-64 archive](HearthAV-linux-x86_64.tar.gz) | Includes setup, source, native helpers, the offline companion and the [desktop Debian package](HearthAV/hearthav_4.1.0~rc2~dev6.2_amd64.deb). Use the [system installer](HearthAV/README.md#installation-and-rebuild) for single-account system upgrades. |
| [Offline companion](HearthAV-Offline-amd64.deb) | Adds optional [one-time startup scanning](HearthAV/OFFLINE-STARTUP.md) on compatible systems. |
| [Offline tools ISO](HearthAV-offline-tools-x86_64.iso) | Use alongside a [trusted recovery OS](HearthAV/RECOVERY.md). This data image cannot boot a computer. |

## For administrators and contributors

The [release build guide](HearthAV/VERIFY.md#build-the-release-files) covers the complete download set. The [installer build guide](HearthAV/README.md#for-administrators-and-developers) and [four VM test results](HearthAV/VM-SETUP.md) cover the guided preview. The separate [desktop build guide](HearthAV/README.md#rebuild-from-source) covers `4.1.0~rc2~dev6.2`.

- [Unified core 0.2.0~dev6.1 and release blockers](HearthAV/UNIFIED.md) · [Managed evaluation](HearthAV/MANAGED.md) · [Legacy core 0.1.0~rc1](HearthAV/CORE.md)
- [Settings and limitations](HearthAV/PROTECTION.md) · [Inspection rules](HearthAV/INSPECTION.md) · [File intake](HearthAV/INTAKE.md) · [Local Firefox checks](HearthAV/WEB.md)
- [Private reports and audit tools](HearthAV/AUDIT.md) · [Example reports](HearthAV/example-report/) · [Recovery](HearthAV/RECOVERY.md) · [Protecting backups](HearthAV/PRESERVATION.md)
- [Security review](HearthAV/SECURITY.md) · [Defense audit](HearthAV/DEFENSE-AUDIT.md) · [Rollout evidence](benchmarks/rollout.md) · [GNU GPL v2](HearthAV/LICENSE)

### Security research & future testing

- [Master Research Report (Rounds 0–5 Red-Team vs Blue-Team R&D)](research/RESEARCH_REPORT.md) — Complete scientific methodology, benchmarks, ablation study, and hypothesis scorecard (`H1–H18`)
- [Future Tests & Validation Roadmap](research/FUTURE_TESTS.md) — Recommended QEMU kernel/BPF, 50k-file multi-distro, malware-zoo, differential fuzzing, and field-pilot tests
- [Research Directory & Reproducible Benchmarks](research/README.md) — Reproducible corpus generators, evaluation harness, per-round lab reports, and standalone prototypes

## Ways to give

You can support **HearthAV development** through [GitHub Sponsors](https://github.com/sponsors/Adri6336), [Buy Me a Coffee](https://buymeacoffee.com/spacecowgoesmoo), or [Cash App ($TechPriest49)](https://cash.app/$TechPriest49).

To support **victims of abuse and violation**, you can [donate directly to RAINN](https://give.rainn.org/donate).
