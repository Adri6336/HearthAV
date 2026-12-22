# HearthAV for Linux

HearthAV checks downloads and other files for possible threats. Scans run locally. You can review findings in Activity and choose when HearthAV can act automatically.

**HearthAV** brings local file scanning, real-time monitoring, HearthProbe, HearthShell Bash inspection, HearthImmune, and the optional unified eBPF/Rust defense core together in one guided desktop installer. [Download the guided installer from GitHub Releases](https://github.com/Adri6336/HearthAV/releases) and [verify its signed checksums](HearthAV/VERIFY.md) before opening it. The full [Orbit chime](HearthAV/system/orbit.wav) plays once after a successful new installation.

**Building from source?** Build a complete release bundle with `bash build-release.sh <DIR>` — see [VERIFY.md](HearthAV/VERIFY.md#build-the-release-files). It includes HearthImmune, [HearthWall network controls and HearthGate launch checks](HearthAV/HEARTH-DEFENSES.md), and the unified core.

The [Ar Lorg Dóchais interface](HearthAV/docs/archive/audits/DESIGN-AUDIT.md) is shown below. See the [security audit journal](PRE_RELEASE_AUDIT_JOURNAL.md) and [VM and release checks](research/reports/vm-lifecycle.md) for verification records.

## Install HearthAV

### Build and install from this repository

Clone the repository and run the installer as your regular user. It requests administrator approval for packages and services. Review the selected options before continuing. Depending on your choices and system support, setup can build the Unified Core and Debian Live Rescue, and configure BPF LSM in your bootloader.

```sh
git clone https://github.com/Adri6336/HearthAV.git
cd HearthAV
./install-hearthav.sh
```

- Enter option numbers to toggle features. Enhanced monitoring and immune healing are opt-in. Press **Enter** on an empty line to install or **Q** then **Enter** to quit.
- The menu, live output and final prompt resize with the terminal. The shield disappears first to leave room for the settings. In a short window, type `>` or `<` and press **Enter** to change pages. You can resize while typing.
- Use `--ascii` if your font misaligns the graphics, `NO_COLOR=1 ./install-hearthav.sh` for monochrome, or `--verbose` for raw build output.
- Preview first without changing anything: `./install-hearthav.sh --check`
- Uninstall HearthAV (keeps history & quarantine): `./install-hearthav.sh --uninstall`
- Full Uninstall (purge all history, quarantine, caches, and revert BPF LSM boot entry): `./install-hearthav.sh --purge`
- Faster install without the Debian Live Rescue image (no Docker needed): `./install-hearthav.sh --no-rescue`

On supported x86-64 APT desktops with UEFI and systemd-boot, installing Rescue also creates **`~/HearthAV-Rescue/HearthAV-Rescue-amd64.iso`** and its SHA-256 checksum. This works with the source installer and the current all-in-one installer. Setup leaves USB drives untouched. [Verify and use the bootable USB image](HearthAV/RESCUE.md#automatic-iso-creation).

On APT systems, `--check` shows the distribution source file that setup will use. Setup skips third-party repository files and leaves system-wide APT settings unchanged. On Pop!_OS it looks for `/etc/apt/sources.list.d/system.sources` first. If setup cannot identify a supported archive, check that the distribution sources are enabled and separate from third-party entries. Custom mirror domains may be unsupported.

**If setup fails or you cancel**, wait for cleanup to finish. Setup tries to restore the previous app, shortcuts, core, monitor settings and Rescue ISO. It checks the selected services before committing an update. Boot configuration and the reusable build cache wait until those checks pass. A failed Unified Core build stops setup so an update cannot silently switch you to the file scanner.

Check the first error and any recovery instructions in the final message. The default log is `~/.local/state/hearthav-desktop/install.log`. Setup preserves files changed by someone else and reports any recovery folder. Shared Linux packages, updates to existing Rescue packages, service accounts, threat definitions, build caches and security history may remain. A power loss or forced kill can interrupt recovery.

### Or use the pre-built guided installer from GitHub Releases

Download the verified **HearthAV-Setup.run** (or **HearthAV-Setup-AllInOne-with-Rescue.run**) from [GitHub Releases](https://github.com/Adri6336/HearthAV/releases). You’ll need internet access during setup. Check [which systems and kernels passed earlier trials](HearthAV/README.md#tested-linux-systems) first. Debian 12 with Linux 6.1 and Ubuntu 22.04 with Linux 5.15 lack a required scanner safety feature.

1. **On a Steam Deck**, choose **Steam → Power → Switch to Desktop** first. On other computers, start from your usual desktop.
2. **Open the folder with the installer.** Right-click the installer, choose **Properties → Permissions** and allow it to run as a program. Open it and choose **Run**. Only run a copy from a source you trust.
3. **Choose your protection.** Review the checked options and the Downloads folder shown. Clear any features you don’t want before choosing **Install HearthAV**. Linux may ask for your password more than once to install software and start services.
4. **Wait for the scanner test.** The first download can take several minutes. When the test passes, choose **Open HearthAV**. Later, look for **HearthAV** in your applications menu.

![Setup with Unified protection, background checks, enhanced monitoring, Bash inspector, quarantine and brief pauses selected](HearthAV/HearthAV-Setup.png)

| Choice | What it does |
| --- | --- |
| **Unified protection** | Recommended on supported 64-bit Intel and AMD PCs. Includes file scanning, extra checks for new programs and a system service that watches for suspicious activity. Your version of Linux determines how much the service can see. |
| **File scanner** | Checks files without installing the system monitoring service. Leave background checks off to scan only when you choose. |
| **Check files in the background when I sign in** | Starts immediately and runs even after you close the window. Checks common folders such as Downloads. |
| **Enhanced monitoring** | Checks files and apps more often, learns local patterns and flags more unusual activity. Uses more CPU and battery. |
| **Bash inspector** | Reviews copied shell commands locally. It tries to clear the clipboard while you review a command. |
| **Quarantine matching downloads** | Moves eligible files aside after two independent scans confirm the same signature. A false positive is possible. Use **Activity → Restore…** after verifying a file. |
| **Pause matching apps** | Briefly pauses matching native programs for about five seconds after the same confirmation. They can keep running afterward. |
| **Add a shortcut in ~/Desktop** | Available when you control an existing `~/Desktop` directory. Some desktops hide icons. |

On **SteamOS**, setup leaves the system image unchanged. The offline scanner can read and change files in your home folder for scanning, quarantine and restore. A separate updater goes online for threat lists. Background monitoring and the unified core are unavailable there.

Manual scans report findings for you to review. [Automatic actions](HearthAV/PROTECTION.md#when-hearthav-can-act) require a live monitor and apply only to eligible downloads. To receive alerts only, clear both automatic actions. Setup leaves your firewall rules alone unless you switch from Unified protection to File scanner, which removes the HearthAV service and its rules.

On native Linux, setup can create decoy files in your home even when you choose manual scanning. The monitor can watch these files and open local listeners while running. Use `hearthav decoy status` to check coverage. SteamOS skips this feature.

If the file opens as text, right-click an empty spot in its folder, choose **Open in Terminal** and paste this one line. Press Enter.

```sh
sh HearthAV-Setup.run
```

Use `sh HearthAV-Setup.run --check` to preview the plan. From the extracted archive, `sh HearthAV/install.sh --check` also checks that the adjacent installer matches the desktop source. Start as your usual user, without `sudo`.

## Your first scan

Choose **Quick scan** to check Downloads, Desktop and `~/.local/bin` where available. To check a specific download before opening it, choose **Scan a file…**. Use **Scan a folder…** for Documents or another folder.

Quick scan and the monitor read folder locations from `~/.config/user-dirs.dirs`, even if you set a different `XDG_CONFIG_HOME`. Check the monitor’s actual targets in **Advanced** or with `hearthav status`. If you move a folder, scan its new location manually until the monitor shows it. See [Choose what to check](HearthAV/README.md#choose-what-to-check).

![HearthAV Overview with background checks, Bash inspection and automatic response enabled](HearthAV/HearthAV-preview.png)

The symbol on the bottom bar matches the status on **Overview**. A filled circle means protection is active, an open circle means manual mode, a diamond calls for attention and a triangle calls for immediate action. Select **Files**, **Bash**, **Network**, **Threat list** or **Integrity** for details.

| What you see | What to do |
| --- | --- |
| **Manual scans only** | You choose when to scan. On Ubuntu, Debian and Fedora Workstation, choose **Start watching** to check for changes while this window stays open. To start checks at sign-in, reopen setup and choose **Update or change**. |
| **No new warnings** | Nothing new was flagged in the files checked. A scan can miss threats. Keep your system updated and back up important files. |
| **Something needs review** | Leave the file closed. Choose **Review Activity** and select the warning for advice. |
| **Scan incomplete** | Check **Activity** for files HearthAV couldn’t fully read. They may be too large, locked or password-protected. |

## Review copied Bash commands

On supported 64-bit Intel and AMD desktops, guided setup selects **Bash inspector** by default. To change it later, open **Protection → Bash inspector** and choose **Save settings**. Try copying `ls -la` to see the drawer slide in from the right.

HearthAV tries to clear the active clipboard while it checks a recognized command locally. It never runs the command. Scroll through [**What it would do**](HearthAV/HearthAV-Bash-scroll.png) or expand **Show exact command** to check hidden characters. The verdict and buttons stay in view.

**Escape** and **Discard** dismiss the review without copying, even while the check runs. **Copy command** restores the original text, including hidden characters and line breaks. For risky commands, HearthAV emphasizes **Discard command** and asks for confirmation before restoring dangerous text. **Skip check & copy** bypasses an unfinished review. Check the drawer for a failed clear or an unconfirmed copy. A newer selection takes precedence.

![HearthAV flags a command that would download and run code with administrator privileges](HearthAV/HearthAV-Bash.png)

The installed inspector can work across apps with the main window closed on X11 and supported Wayland desktops. On GNOME Wayland, setup installs and requests activation of the [version 4 extension](HearthAV/PROTECTION.md#bash-inspector) when you select the inspector. **Sign out and back in after installing or updating it.** A fast paste can get ahead of the check, and clipboard managers may retain a copy.

## Sounds and offline scanning

**First Light** is the default voice for the Ar Lorg Dóchais desktop. Open **Protection → Notification sounds** to preview 21 cues, change banks or choose **Silent**. [See the sound controls](HearthAV/HearthAV-Sounds.png).

**[HearthAV Rescue](HearthAV/RESCUE.md)** is the graphical Debian Live scanner. Start it from a UEFI USB drive or choose **Offline scan → Prepare Rescue…** with the companion and live image packages installed. Choose one Linux volume, unlock LUKS when prompted and review the read-only scan. Desktop launches can return an encrypted report. The compact Linux image includes offline definitions. [Build or reassemble the ISO for GitHub](HearthAV/RESCUE.md#distribute-rescue-on-github). Rescue images are unsigned and have no Secure Boot trust chain. See the [encrypted Pop!_OS retest and findings](HearthAV/docs/archive/vm-tests/VM-RESCUE-RETEST.md).

**Offline scan** can start a one-time, read-only check of the ext4 system volume from a supported Linux desktop. It needs the offline companion from the same build on a compatible systemd-boot machine. [Check compatibility and follow the startup guide](HearthAV/OFFLINE-STARTUP.md) before preparing a scan. After startup, open **Offline scan** to see findings, gaps and the saved report. [See the encrypted Pop!_OS VM test and screenshots](HearthAV/docs/archive/vm-tests/VM-OFFLINE.md).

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

FreshClam keeps threat lists up to date. On SteamOS, open the app while online to let it check.

To update the engine and app, close HearthAV, open the latest verified installer and choose **Update or change**. Setup requests available ClamAV and FreshClam updates from your Linux software sources, rebuilds the scanner and Bash tools, updates the selected Unified core and refreshes an existing HearthAV GNOME extension for this account. It keeps saved choices and shows them for review. On SteamOS, setup rebuilds the separate scanner environment.

To uninstall, open the installer, choose **Remove…** and then **Remove HearthAV** (or run `sh HearthAV-Setup.run --remove` / `sh HearthAV/uninstall.sh`). Your history, quarantined files and downloaded software stay on your computer. [See exactly what stays](HearthAV/README.md#update-or-remove-hearthav).

## If you get a warning

Keep the file closed while you investigate. **Quarantine…** moves an eligible file into a private folder. It can’t stop a program that is already running. If you’re unsure, choose **Investigate** and ask someone you trust for help. Only use **Mark safe…** after checking the warning independently.

To save a [detection report](HearthAV/AUDIT.md#export-a-detection-report), select a finding in **Activity** or **Investigate**, choose **Export…** and pick a local folder. Review the text file for private details such as full paths before sharing it.

![An example signature match in Activity with the file, reason and available actions](HearthAV/HearthAV-Activity.png)

Open **Quick guide** in the app for help or read the [desktop guide](HearthAV/README.md) for restoring files, checking updates, fixing setup problems and removing HearthAV.

## Signed release downloads

Pre-built installers, packages, and signed checksums (`SHA256SUMS`, `SHA256SUMS.sig`, `HearthAV-release.pem`) are published on [GitHub Releases](https://github.com/Adri6336/HearthAV/releases). [Verify the signed checksums](HearthAV/VERIFY.md) after downloading and obtain the release key fingerprint independently before verifying.

| Download (on [GitHub Releases](https://github.com/Adri6336/HearthAV/releases)) | Contents |
| --- | --- |
| `HearthAV-Setup-AllInOne-with-Rescue.run` | Complete single-package guided installer with Desktop, Unified core, Offline boot scanner, and embedded Debian Live Rescue. |
| `HearthAV-Setup.run` | Guided installer with Desktop, Unified core and Offline boot scanner. The Rescue image is optional at build time. |
| `HearthAV-linux-x86_64.tar.gz` | Includes setup, source, native helpers, the offline companion and the desktop Debian package. Use the [system installer](HearthAV/README.md#installation-and-rebuild) for single-account system installation. |
| `HearthAV-Offline-amd64.deb` | Adds optional [one-time startup scanning](HearthAV/OFFLINE-STARTUP.md) on compatible systems. |
| `HearthAV-offline-tools-x86_64.iso` | Use alongside a [trusted recovery OS](HearthAV/RECOVERY.md). This data image cannot boot a computer. |

## For administrators, security auditors, and contributors

For AI coding agents, contributors, and security auditors, start with the [Development Instructions & Engineering Contract](DEVELOPMENT.md) and the auto-generated, drift-checked architecture ledgers (regenerated via `python3 HearthAV/tools/gen_docs.py`):

- [Architecture Index](HearthAV/docs/generated/ARCHITECTURE_INDEX.md) · [Trust Boundaries & Privilege Matrix](HearthAV/docs/generated/TRUST_BOUNDARIES.md) · [Kernel ABI, eBPF, IPC & FFI Ledger](HearthAV/docs/generated/ABI_IPC_BPF_LEDGER.md)
- [Classified Subsystem Map](HearthAV/docs/generated/SUBSYSTEM_MAP.md) · [Live CLI & Policy Surface](HearthAV/docs/generated/CLI_AND_POLICY_SURFACE.md) · [Historical Docs Archive (unreliable snapshots)](HearthAV/docs/archive/README.md)

The [release build guide](HearthAV/VERIFY.md#build-the-release-files) covers the complete download set. The [installer build guide](HearthAV/README.md#for-administrators-and-developers) and [VM test results](HearthAV/docs/archive/vm-tests/VM-SETUP.md) cover guided desktop setup. The separate [desktop build guide](HearthAV/README.md#rebuild-from-source) covers building from source.

- [Unified core guide](HearthAV/UNIFIED.md) · [Security audit journal](PRE_RELEASE_AUDIT_JOURNAL.md) · [HearthWall & HearthGate](HearthAV/HEARTH-DEFENSES.md)
- [Settings and limitations](HearthAV/PROTECTION.md) · [Inspection rules](HearthAV/INSPECTION.md) · [File intake](HearthAV/docs/archive/legacy-core/INTAKE.md) · [Local Firefox checks](HearthAV/WEB.md)
- [Private reports and audit tools](HearthAV/AUDIT.md) · [Example report](HearthAV/example-report/HearthAV-report.txt) · [Recovery](HearthAV/RECOVERY.md) · [Protecting backups](HearthAV/docs/archive/design-notes/PRESERVATION.md)
- [Security review](HearthAV/SECURITY.md) · [Defense audit](HearthAV/docs/archive/audits/DEFENSE-AUDIT.md) · [Rollout evidence](benchmarks/rollout.md) · [GNU GPL v2](HearthAV/LICENSE)

### Security research & future testing

- [Master Research Report (Rounds 0–5 Red-Team vs Blue-Team R&D)](research/RESEARCH_REPORT.md) — Complete scientific methodology, benchmarks, ablation study, and hypothesis scorecard (`H1–H18`)
- [Future Tests & Validation Roadmap](research/FUTURE_TESTS.md) — Recommended QEMU kernel/BPF, 50k-file multi-distro, malware-zoo, differential fuzzing, and field-pilot tests
- [Research Directory & Reproducible Benchmarks](research/README.md) — Reproducible corpus generators, evaluation harness, per-round lab reports, and standalone prototypes

## Ways to give

You can support **HearthAV development** through [GitHub Sponsors](https://github.com/sponsors/Adri6336), [Buy Me a Coffee](https://buymeacoffee.com/spacecowgoesmoo), or [Cash App ($TechPriest49)](https://cash.app/$TechPriest49).

To support **victims of abuse and violation**, you can [donate directly to RAINN](https://give.rainn.org/donate).
