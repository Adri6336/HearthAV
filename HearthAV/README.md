# Getting started with HearthAV

**HearthAV** provides guided desktop installation, real-time monitoring, HearthProbe, HearthShell Bash inspection, HearthImmune, and the optional unified defense core. For single-account system package installation, see [Installation and rebuild](#installation-and-rebuild).

[Verify the release checksums](docs/guides/VERIFY.md) before installing. If you [rebuild locally](docs/guides/VERIFY.md#build-the-release-files), keep the new installer’s SHA-256 alongside the Git revision.

HearthAV integrates HearthImmune and [HearthWall and HearthGate](docs/guides/HEARTH-DEFENSES.md) into unified protection. Build the desktop and core together with `build-release.sh` to include all protections.

## Set up the app

Open the verified **`HearthAV-Setup.run`** (or **`HearthAV-Setup-AllInOne-with-Rescue.run`**) from [GitHub Releases](https://github.com/Adri6336/HearthAV/releases) and follow the prompts. [See the illustrated starting screen and step-by-step instructions](../README.md#install-hearthav). From its `HearthAV/` subdirectory, `sh install.sh` starts the same setup. If an adjacent bundle lacks a matching source record the launcher stops. Build a current bundle before retrying.

On supported Intel and AMD PCs, **Unified protection** adds a system service that watches for suspicious activity for your account. Choose **File scanner** to leave the system service out. **Check files in the background when I sign in** starts the file monitor and keeps it running after the window closes.

On a new native setup, review the preselected options before continuing. **Enhanced monitoring** increases sensitivity and frequency at the cost of more power. **Bash inspector** checks copied shell commands locally on x86-64. Two independent scans must agree before HearthAV can quarantine an eligible download or pause a matching app for about five seconds. The program can continue afterward. Clear either option to decline it. See [defaults, limits and recovery](docs/guides/PROTECTION.md#when-hearthav-can-act).

You can cancel before setup starts. Once you continue, it downloads the software it needs, prepares a scanner for this computer and checks it with harmless test files. If that test fails, setup leaves the previous app in place. Linux may keep software or updates it already installed.

On a fresh install, guided setup plays [Orbit](system/orbit.wav) once when the scanner passes and setup finishes without warnings. The single-account system installer waits for its startup and health checks to pass. The full 5.83-second First Light chime continues if you immediately open HearthAV or close setup. **Silent** mutes it. Updates and manual scanner tests keep their usual feedback.

To reproduce the chime from the [score](system/sound_design/orbit.py) with NumPy and SciPy, run `python3 system/sound_design/orbit.py /tmp/orbit.wav` from this directory. These dependencies are only for sound design.

## Tested Linux systems

These results describe earlier trials on specific x86-64 images. The scanner needs Landlock ABI 3 or newer. Run `sh HearthAV-Setup.run --check` as your normal account to preview the plan without changing the system. This check cannot confirm repository availability or a successful installation.

| Your computer | What setup does |
| --- | --- |
| Ubuntu 22.04, 24.04 and 26.04 | Uses APT and FreshClam. On 22.04, Linux 5.15 reported Landlock 1 and setup stopped. The supported [Ubuntu HWE kernel](https://ubuntu.com/kernel/lifecycle) at 6.8 passed after a reboot. Some Ubuntu kernels limit system monitoring to network activity. File scans still work. |
| Debian | Debian 13 passed both fresh and after a [Debian 12 to 13 upgrade](https://www.debian.org/releases/trixie/release-notes/upgrading.en.html). Stock Debian 12 with Linux 6.1 reported Landlock 2 and setup stopped. Keep the kernel protections enabled. |
| Linux Mint 27 Cinnamon and Pop!_OS 26.04 | Guided setup and file alerts worked in live desktop sessions. The Pop!_OS test had network-only kernel monitoring. These tests ended with removal on the same boot. |
| Fedora Workstation | Uses Fedora’s software manager (DNF) and FreshClam. With SELinux enforcing its rules, firewall management stays with Linux. Read-only editions such as Silverblue need a different package. |
| Rocky Linux 10.3 | An administrator provided EPEL packages for the [ClamAV development files](https://packages.fedoraproject.org/pkgs/clamav/clamav-devel/) and [FreshClam](https://packages.fedoraproject.org/pkgs/clamav/clamav-freshclam/). HearthAV adds no repositories. Setup works without the optional Wayland window positioning library. |
| SteamOS | Start in [Desktop Mode](https://help.steampowered.com/en/faqs/view/671A-4453-E8D2-323C). Setup uses [Podman](https://distrobox.it/compatibility/) to prepare a separate Debian environment for this account. Setup leaves the system image unchanged. |

On SteamOS the app can read and change files in your home folder so it can scan, quarantine and restore them. It runs without network access. A separate updater can go online and has access to the downloaded threat lists. It checks on launch when a required file is missing or empty, or the daily file is at least a day old or dated in the future. Reopen HearthAV while online to retry an update. Only scan files inside your home folder.

For Alpine, Arch and openSUSE Tumbleweed, see [portable builds](docs/guides/PORTABLE.md). A passing test in a virtual machine does not guarantee the same desktop, hardware or package availability on your computer.

## Choose what to check

You don’t have to change any settings before your first scan.

- **Quick scan** checks Downloads, Desktop and `~/.local/bin` where those folders exist. It skips links and special files.
- **Scan a file…** checks a file you choose without running it.
- **Scan a folder…** also checks subfolders. Use it to check Documents, Pictures or a folder you copied from another computer.
- **Stop scan** ends the current scan. Files still waiting won’t be checked.

Quick scan and the monitor read folder locations from `~/.config/user-dirs.dirs`. The defaults are `~/Downloads` and `~/Desktop`, plus `~/Documents` and `~/Pictures` for bulk-change alerts. A custom `XDG_CONFIG_HOME` does not redirect this lookup. Choose **Scan a folder…** or pass the folder to `hearthav scan` to check another location. See **Advanced** or `hearthav status` for the monitor’s reported targets.

Background checks watch the Quick scan folders for new or changed files. They also cover selected startup items, browser add-ons, running apps and local early-warning intrusion traps ([deception.py](src/monitoring/deception.py)). HearthAV watches for many changes to documents in a short time. Use **Scan a folder…** to check the contents of your documents.

When a background scan takes more than a quarter of a second, the full monitor can check a newly arrived file up to 512 KiB alongside it. Both checks share the same loaded signatures. If available memory is low or unknown, the file stays in the regular queue. A file can still open before checking finishes. Keep unexpected downloads closed while you review them.

**Manual scans and scanner tests load another copy of the threat list.** To keep a running monitor available, HearthAV can decline a second scan when memory is low. No files were checked by that request. Let startup finish, close other applications or ask your administrator to check the memory limit, then retry. The [portable guide](docs/guides/PORTABLE.md#run-the-desktop-or-monitor) explains the estimates.

Check **Activity** even if you missed a desktop alert. The sign-in monitor records findings before requesting a notification. If the desktop rejects a request, a new unsuppressed observation can try again after five seconds. A successful request cannot tell HearthAV whether you saw the warning.

Native setup can create decoy files in your home even if sign-in checks are off. The monitor can also open a Unix socket and an IPv4 loopback listener. Check `hearthav decoy status` for coverage. Stop the monitor before using `hearthav decoy provision` to create missing traps or `hearthav decoy retire PATH` to register an already retired credential file as a trap. SteamOS skips these traps.

If you turned off sign-in checks, **Start watching** checks for changes until you choose **Stop watching** or close the window. To change what starts automatically, reopen setup. The unified service runs separately. Switching to **File scanner** removes that service and any firewall rules you added through HearthAV.

Use **Protection** to adjust power use or decide which background checks to run. **Use defaults** previews the suggested choices on both settings pages. Review the unsaved counts, then choose **Save settings** or **Discard** for both pages. **Watch running apps** must be on to check loaded code or pause matching apps. SteamOS shows only the desktop controls.

Use **Protection → Bash inspector** and **Save settings** to change clipboard review. The drawer shows a verdict and a scrollable list of steps. **Escape** dismisses the review without copying. **Copy command** requests the original text. Dangerous commands require an extra confirmation. **Skip check & copy** requests the text before the verdict. If clearing failed, the command may still be on the clipboard. Check for a newer selection or an unconfirmed copy before pasting. See [Bash inspector coverage and limits](docs/guides/PROTECTION.md#bash-inspector). For an x86-64 source checkout, run `./packaging/build-hearthshell.sh` in this folder before opening the app. The regular build and guided installer compile the helpers automatically.

Fresh installs start in **Luna XP** (with matching **Rolling hills** artwork; upgrades keep saved choices, and `./install-hearthav.sh` runs the new **`LunaTUI v1`** windowed Luna XP terminal installer — see the [LunaTUI v1 Research Paper](../research/papers/2026-12-27_HEARTHAV_LUNATUI_V1_DYNAMIC_WINDOWED_INSTALLER_PAPER.md)). Use **Appearance → Themes** to choose Hearth Classic, Frutiger Aero, Neon, Desktop 98, Tangerine, Midnight Hi-Fi or Luna XP. Keep a favorite picture, follow the theme or select **Original shield**. **Use as background** starts off for every theme. The [Bash inspector](docs/guides/APPEARANCE.md#bash-inspector) picks up the theme when the next review opens. Changing the look leaves sound and protection settings alone. For the full Windows XP feel, keep **Luna XP** with **Rolling hills** and press **Use Daybreak**.

In **Appearance → Sound effects**, choose a main bank, volume and automatic playback level. Preview, change or mute individual events. You can still reach this panel from **Protection → Customize notification sounds…**. Visual alerts remain available in silence. See the [appearance and sound guide](docs/guides/APPEARANCE.md) for every pairing and how to return to the original look.

![The Daybreak waveform and event choices in Appearance](docs/images/HearthAV-Sounds.png)

For a one-time startup check on a compatible systemd-boot machine, see [Scan before the system volume mounts](docs/guides/OFFLINE-STARTUP.md). The desktop and its optional administrator companion install separately.

For graphical offline recovery, see [**HearthRescue v2**](docs/guides/RESCUE.md)—read-only Debian Live inspection across `ext4`, `btrfs`, and `xfs` volumes (plain, LUKS, and linear LVM) with Forensic-First / ClamAV-Last **Quick Forensic** and **Full Deep** modes, live-instantiated `V_live ↔ V_off` cross-view handoff from the desktop, and a tri-domain CPU/NVMe/battery governor (`0.0 J/hr` idle overhead, low-battery auto-checkpointing).

## What a warning means

Open **Activity** and select a row. **Needs attention** counts unsilenced matches and review alerts, including older findings. **All activity** includes other checks and changes. Each view shows up to 250 recent entries. Read the source, filename and reason before acting. **Technical details** contains the file fingerprint when available.

![Example Activity table showing a signature match, a review, a change and incomplete checks](docs/images/HearthAV-Activity.png)

**Investigate** groups related findings. Select a row to see the recorded reason, path and file hash when available. Tables show local time. Hover over a row for UTC, which is also used in the saved report. On desktops that support alert actions, **View activity** opens the local history and **Open recovery guide** shows steps you can take.

![Investigate shows a review queue with example findings and local times](docs/images/HearthAV-Investigate.png)

Open **Tools → Processes** (or run `hearthav gui --processes`) for **HearthProc v1**, an on-request (`0.0 J/hr` idle) plain-English process tree with `E0`–`E4` epistemic tiers, anti-masquerading, `io_uring`/AI-APT correlation, secret redaction, and an explicit *Not checked* proof drawer.

![HearthProc v1 Processes view in the Luna XP theme flagging a kworker masquerade with plain-English contrastive reasoning and spatial context](docs/images/HearthAV-Processes.png)

| Warning | What it means | What to do |
| --- | --- | --- |
| **Major intrusion alert** | Intrusion traps reached the major alert threshold (`deception.major`). Indexing and home scans can also read decoys. The score has no measured probability of compromise. | **Disconnect from the network immediately** and keep flagged files closed. Record the alert time, run a full scan (`hearthav scan ~`) and run an offline scan from [trusted recovery media](docs/guides/RECOVERY.md). Review Activity for separate signature and trap alerts, including any that predate the scan. Cannot be marked safe via MCP. |
| **Signature match** | The scanner found a pattern associated with a known threat. | Keep the file closed. Consider **Quarantine…** while you check the source. |
| **Needs review** | Something looked unusual. A legitimate app can cause this too. | Choose **Investigate** to see related events. Ask for help if you’re unsure. |
| **Change** | HearthAV noticed a change, such as a new startup item. | Check whether you just installed or updated something. |
| **Partial scan** or **Check failed** | Some content couldn’t be checked. | Leave **Include partial scans** on. Read the reason and verify the source before using the file. |

For a major intrusion warning, follow the [three recovery steps on Overview](docs/images/HearthAV-Crisis.png).

**Quarantine…** asks before moving a file manually. With automatic quarantine enabled, the monitor can also move an eligible download after two scans agree. Review the outcome in **Activity**. Quarantining a file can’t undo anything that already ran. **Restore…** puts a file and its permissions back. Only restore files you have independently verified.

**Mark safe…** can silence repeat warnings. It won’t repair a file or return it from quarantine. To bring warnings back, choose **Safe list**, select the entry and choose **Undo safe…**.

Need a second opinion? Select a finding in **Activity** or **Investigate**, choose **Export…** and pick a local folder. HearthAV saves one [text report](docs/guides/AUDIT.md#export-a-detection-report) for that finding with the evidence, actions recorded and suggested next steps. Review paths, names and other private details before sharing. HearthAV doesn’t send the report anywhere.

## If something goes wrong

| Problem | Try this |
| --- | --- |
| The installer opens in a text editor or nothing happens | Right-click inside its folder, choose **Open in Terminal** and run `sh HearthAV-Setup.run --terminal`. Type `y` and press Enter only if you agree with setup’s plan. |
| Setup needs a password | Use the system’s administrator prompt. Terminal passwords may show no characters as you type. On a work computer, ask the administrator first. |
| The first download is taking a long time | Keep the computer online. The first threat list can take several minutes. If setup stops, try again later. |
| A security feature is missing | Apply your Linux updates and restart. Keep the system’s security features enabled. Some versions can’t run the scanner. |
| You want to check the scanner | Go to **Quick guide → Test scanner**. The test uses harmless examples. It checks that the scanner works, without checking your personal files. |
| Another installation was found | Leave it in place. Guided setup won’t overwrite a separate system installation. Remove the existing installation first or keep using it. |

## Update or remove HearthAV

**Threat lists** update through FreshClam. On SteamOS, open the app while online. The updater runs when a required list is missing or the daily list needs refreshing.

**Engine and app updates** run together. Close HearthAV, open the latest verified installer and choose **Update or change**. On APT and DNF systems, setup checks for available ClamAV library and FreshClam updates even if all dependencies are installed. It requests only those packages and missing requirements. Linux may need to update dependencies. Setup rebuilds the local scanner and Bash tools, checks the threat lists and tests the scanner before replacing the app. Unified installations also receive the bundled core. Rerunning an installer uses its bundled HearthAV version.

On SteamOS, setup rebuilds the separate scanner environment with available Debian packages. FreshClam may recommend a newer engine even when your distributor’s packages and threat lists are current.

**Saved choices** carry forward. If you previously used background checks without a saved profile, review the selected options before updating. Setup refreshes an existing Bash inspector GNOME extension even if you leave the inspector off. On GNOME Wayland it also installs the extension when needed and requests activation if you select the inspector. Sign out and back in to load changed files. If GNOME blocks extensions or setup reports a warning, check **Protection** and GNOME Extensions.

To uninstall, open the installer, choose **Remove…** and confirm **Remove HearthAV**. In a terminal, run `sh HearthAV-Setup.run --remove` or, in this source folder, `sh uninstall.sh` (or `sh install.sh --remove`).

Removal stops HearthAV’s services and removes the application, shortcuts, Bash inspector autostart entry, HearthAV GNOME extension and its own firewall rules. Your settings, history and quarantine stay in `~/.local/state/hearthav-desktop`. Reinstall HearthAV for this account to review them again. System packages, the threat list and the system updater stay in place. The unified service’s inactive account and archived history are retained. SteamOS keeps the downloaded Podman images and threat list.

## For administrators and developers

Use `sh install.sh --version` to see the version label and `sh install.sh --check` to preview setup without authorizing changes. For text prompts, use `--terminal`. Choose `--scanner-only` for manual scanning or `--unified` to enable the core and sign-in checks. Add `--no-autostart` to leave sign-in checks off. No option skips confirmation.

On native Linux the individual switches are `--quiet-shield`, `--enhanced`, `--inspector`, `--auto-quarantine`, `--pause-process`, `--immune-heal`, and `--no-sysctl`. Use `--no-` before a boolean switch to decline it, such as `--no-inspector` or `--no-immune-heal`. To preview a monitored install with alerts only, run `sh install.sh --check --no-auto-quarantine --no-pause-process`.

To create the full standalone installer from this directory, prepare the [unified build dependencies](docs/guides/UNIFIED.md#build-and-check-without-installing) on x86-64. Use new output paths.

~~~sh
work=$(mktemp -d)
/usr/bin/python3 -IB packaging/build-core.py --unified "$work/core"
/usr/bin/python3 -IB packaging/build-setup.py --core "$work/core" "$work/HearthAV-Setup.run"
~~~

The builder verifies the staging inventory and includes the daemon, client, recovery tool and Landlock+seccomp `HearthProbe` + YARA-X scan worker. Omitting `--core` makes a scanner-only bundle. The scanner builds locally. See the [portable build guide](docs/guides/PORTABLE.md) for library requirements. The setup window uses Python 3.10+, GTK 3 and PyGObject. Zenity, KDialog and terminal prompts provide simpler fallbacks. SteamOS needs rootless Podman and a working desktop display. See the [VM results](docs/archive/vm-tests/VM-SETUP.md) and [privilege boundaries](docs/guides/SECURITY.md#guided-desktop-installation) for architecture details.

**The sections below cover the separate system installation.** Its boot scanner, independent integrity service and managed policies require system installation. Guided desktop installation uses a separate per-user verifier for [automatic actions](docs/guides/PROTECTION.md#when-hearthav-can-act). For building from source, see [Rebuild from source](#rebuild-from-source).

<details>
<summary>System services, terminal commands, security limits and recovery</summary>

## Optional system protection

The [managed evaluation](docs/archive/legacy-core/MANAGED.md) ties enrollment to a verified release and checks every enrolled account before ordinary startup. It has a separate administrator workflow. The legacy single-account installer cannot activate or replace it. Read the guides to [file intake](docs/archive/legacy-core/INTAKE.md) and [local site checks](docs/guides/WEB.md) before testing those options.

The [unified core](docs/guides/UNIFIED.md) adds a **Network** page with administrator-approved changes, plus optional [HearthWall and HearthGate](docs/guides/HEARTH-DEFENSES.md) protections. File scans still work without the core. Open **Activity** to review a warning. The desktop keeps full background signature scanning by default. The [offline launcher](confinement/sandbox/README.md) runs only jobs you select.

The system-package installer described here leaves a separately installed core and its services alone. The guided Unified option manages its own core.

## Desktop installation overview

**Start with alerts only.** The [settings and response guide](docs/guides/PROTECTION.md) describes the options, the local learning profiles and how to reverse a quarantine. [Review the evidence and limitations](docs/archive/vm-tests/VM-4.md) and the [security review](docs/guides/SECURITY.md). A finding needs investigation. A quiet dashboard cannot establish that a system is clean.

For a managed Pop!_OS desktop use the [signed release verification steps](docs/guides/VERIFY.md) before the [installation section](#installation-and-rebuild). For other distro families or a foreground monitor use the [portable build](docs/guides/PORTABLE.md). The desktop installation changes system files and boot settings. The [research notes](docs/archive/design-notes/THREAT-REVIEW.md) explain why some alerts focus on developer tools and package changes.

See the [audit guide](docs/guides/AUDIT.md) for detailed local reports and redacted queries. For rapid threats, review the [optional kernel execution policy](docs/archive/legacy-core/SHIELD.md) and [offline document copies](docs/archive/design-notes/PRESERVATION.md). The separate [LUKS recovery scanner](docs/guides/RECOVERY.md) checks a selected filesystem from an independently trusted recovery OS.

**For offline verification only**, use the [recovery guide](docs/archive/legacy-core/PLATFORM.md#offline-verification-from-a-trusted-recovery-environment). The optional `--protected` mode works from separate trusted media without installing the desktop package. The [offline VM report](docs/archive/vm-tests/OFFLINE-VM-TESTS.md) covers all six previously unreadable files.

After [installation](#installation-and-rebuild), systemd starts a monitor for one configured account at boot. A separate integrity service monitors the installed files. Look for **HearthAV** in Applications, or run `hearthav gui`. The boot monitor continues when you close the window. Closing the window during a manual scan cancels that manual scan.

**Actions are opt-in.** The installed desktop responder can move confirmed downloads to the vault or pause up to 16 matching native processes together for about five seconds. It never requests termination of a detected program. Review unexpected activity promptly. Never open an unfamiliar file to inspect an alert. A clean result means no enabled rule matched the data examined. Malware can still be missed.

## Audit detections with an AI

Start with `/usr/bin/hearthav audit security` for guard, monitor and audit integrity. Run `hearthav audit` for a JSON summary or `hearthav audit list` for individual events. The [audit API guide](docs/guides/AUDIT.md) explains how to connect an MCP client, review related detections and track new events. Paths and original messages are hidden by default. The default MCP server is read-only. A trusted AI client can also manage individual safe decisions with the [optional decision tools](docs/guides/AUDIT.md#enable-safe-decisions). Installation connects no external service.

## Keep definitions up to date

[FreshClam](https://docs.clamav.net/manual/Usage/SignatureManagement.html) downloads the official ClamAV databases. The installer enables the updater for system startup and waits up to ten minutes for nonempty main, daily and bytecode files and a recent daily file before staging the package. The engine then checks that it can load official signatures. If the download takes longer, FreshClam stays enabled. Check its journal before retrying. Check it with the following commands.

~~~sh
systemctl is-enabled clamav-freshclam.service
systemctl is-active clamav-freshclam.service
~~~

Expect `enabled` and `active`. The monitor checks local threat list files about every 15 seconds between scans. A long scan can delay the next check. When the files change, the monitor reloads the engine and schedules fresh scans. New arrivals can wait in the queue during loading. FreshClam controls how often the system contacts the update service.

HearthAV warns after 72 hours without fresh definitions. The guard flags any of the three required files going missing or a lower loaded daily database version. Keep Pop!_OS and ClamAV updated through your regular system updates. A library or kernel upgrade can require a restart.

## What gets checked

| Location or signal | Coverage |
| --- | --- |
| Installed files | The guard checks ownership, permissions, approved links, installation inventory and SHA-256 at startup and about every 15 seconds. The monitor requires a successful package check before starting. |
| Scanner and audit | The guard checks the main process heartbeat and retains the last verified activity sequence and digest under a separate account. A stalled monitor can trigger automatic restart. |
| Privileged access and boot | The guard compares two module listings, checks privileged accounts, kernel settings, taint indicators and selected firmware data. It monitors selected boot files, binaries and configuration. Review `guard.platform` in `hearthav audit security` even if the service is healthy. See [interpretation and offline verification](docs/archive/legacy-core/PLATFORM.md). |
| System configuration | About once a minute the guard fingerprints selected readable startup, module, device, network dispatcher, package manager, ClamAV, PAM, SSH, sudo, polkit and service configuration. Sensitive changes request a critical alert. Changes may be legitimate. Inspect the system journal for details and coverage gaps. |
| Downloads, Desktop, ~/.local/bin | Existing regular files and new or changed files in subfolders. New files go ahead of background checks. |
| User and system startup entries | Checks selected shell profiles, authorized_keys, user autostart, user systemd units and generators, GNOME extensions, D-Bus services, X sessions, environment settings, systemd configuration, cron locations and /etc/ld.so.preload every 15 seconds. The first snapshot is a baseline, which cannot establish prior integrity. Regular startup files are scanned. Symlink targets are recorded as text. |
| Documents and Pictures | A burst of changes to 30 distinct files with recognized document or media extensions in 10 seconds raises a review alert. These folders receive no routine content scan. Downloads and Desktop also receive burst checks. |
| Running processes | At the default plugged-in interval of three seconds, the monitor samples visible processes belonging to your user. It reviews executable paths and selected interpreter arguments. It also samples file-backed executable mappings for temporary paths or deleted files in your home directory. The mapping check reads metadata only. Short-lived activity can escape sampling. |
| Browser code | Selected browser extension files and native messaging registrations. See [what this covers](docs/guides/INSPECTION.md#browser-files). |
| Intrusion traps | [Decoys](src/monitoring/deception.py) can alert on unexpected accesses or changes. Local listeners depend on service restrictions. The system monitor permits Unix sockets only. Use `hearthav decoy status` to check the current state. |
| Execution attempts | Only an administrator-enabled [barrier](docs/archive/legacy-core/SHIELD.md) blocks direct launches in marked Downloads directories. The updated listener attempts to mark new subdirectories. Check for gaps before relying on it. |
| Any other local file or folder | Choose **Scan a file…** or **Scan a folder…**. Only scan folders you trust HearthAV to read. |

The monitor uses the [folder settings described above](#choose-what-to-check) from when it started. Quick scan reads the current settings each time. Both omit folders mapped to the entire home directory or filesystem root. If the monitor reports a change, scan new locations manually and review the change before restarting it. Existing content is checked on service startup, on a database reload, and after 24 hours of continuous operation. At the default plugged-in setting, a walk every 15 minutes reconciles changed files and directory watches. If a monitored root was missing at startup, it can take that long to be discovered after creation.

The scanner combines **`HearthProbe`** (enabled by default in both `scanner.py`/`hearthprobe*.py` and the sandboxed Rust `hearth-scan-worker`) with [libclamav](https://docs.clamav.net/manual/Development/libclamav.html) official databases, archive and document parsing, phishing and heuristic indicators. Beyond signature matching, `HearthProbe` performs multi-offset polyglot and container carving, multi-layer deobfuscation and XOR recovery, language-agnostic capability graph analysis across mainstream and exotic scripting languages, zero-symbol ELF/eBPF raw-syscall and entropy-morphology inspection, bytecode constant inspection, and statistical anomaly scoring. The [static checks](docs/guides/INSPECTION.md) examine filenames and up to 4 MiB of scripts or 8 MiB of recognized binaries (up to 16 MiB in the Rust worker); larger inputs receive sampled inspection. A separate early check can flag new files while the signature engine is busy. Rules are review indicators and may flag legitimate installers or developer tools. See the [master research report](../research/old/core_hearthprobe/RESEARCH_REPORT.md) and [future tests roadmap](../research/old/core_hearthprobe/FUTURE_TESTS.md) for synthetic benchmark results, limitations, and planned field validation.

For files larger than fast-path limits or ambiguous high-risk cases, **`HearthProbe Deep v1`** (`hearthav deep-probe <path>`, the **Deep Probe File** button in **Processes** and **Activity**, or `HearthMesh` `CueKind::DeepProbe` Value-of-Information escalation at `0.0 J/hr` idle) adds sparse-skipping (`SEEK_DATA`/`SEEK_HOLE`) streaming with exact PELT + Haar wavelets and sequential `e-detector` early exit, dual-gated blind repeating-key XOR recovery, zero-execution Pickle/PyTorch-ZIP/Safetensors/GGUF v2/v3 AI/ML supply-chain auditing, 3-window JS-divergence Chameleon classification, cross-engine `HearthShell`/`HearthProc`/`HearthMem`/provenance fusion, monotone Subjective Logic `(b, d, u, a)` uncertainty scoring, opt-in MicroVM hints, and sanitized 6-question plain-English explanations (`hearthprobe_deep*.py` + Rust `hearth-probe::deep`). See the [HearthProbe Deep v1 Research Paper](../research/papers/2026-12-27_HEARTHPROBE_DEEP_V1_RESEARCH_PAPER.md) and [inspection guide](docs/guides/INSPECTION.md#on-request-and-mesh-escalated-deep-inspection-hearthprobe-deep-v1).

Uniting all eight defense planes, **`HearthMesh v2`** (`core/crates/hearth-fusion/src/mesh/` and `core/bins/hearthd/src/mesh_orch.rs` in zero-unsafe Rust, paired with bit-exact `src/monitoring/hearth_mesh*.py`) adds fixed-memory two-tier `CTEG-2` `SessionCluster` swarm correlation (`64` hot + `64` cold slots, `<= 32 KiB` incremental, per-PID cap `2.0`, `24 h` decay), `OP-eFuse v2` Ville-valid convex subset mixtures and directional shrinkage betting e-detectors ($\hat{\alpha}_{20}=0.0051 \le 0.05$, frozen-on-loss $\pm 15\%$ anchor calibrator), `EVSI-Cue v2` with real `(b, d, u)`/dissonance/`C0`-piggyback pricing and bounded closed-loop `DeepProbeWorker` feedback, Confused-Deputy `BenignRole` capability-envelope revocation (`Ide`/`Build`/`Browser`/`Container`), `BPF_RB_NO_WAKEUP` ring-buffer watermark batching (`16 KiB` / `25 ms`) + `< 1 ms` `MeshPushWake` (`240` idle wakes/hr, `1.04 ms` flash-and-vanish TTD), reversible `R3`/`R4` "Cut the Fuse" containment (`quarantine_lineage_map` + `WallEgressHold` + `HearthImmune`), and zero-PII HMAC-SHA256 `CLOCK_BOOTTIME` cross-reboot checkpoints (`<= 32 KiB`). See the [HearthMesh v2 Research Paper](../research/papers/2026-12-27_HEARTHMESH_V2_AUTONOMOUS_AI_APT_BATTERY_ORCHESTRATION_PAPER.md).

## System installation alert details

Open **Activity**. Controls on this page let you review, quarantine, mark safe or restore an item. Automatic actions have narrower eligibility than manual actions.

1. A **Signature match** means ClamAV found a known pattern. Keep the file closed. Select the alert to see its path and expand **Technical details** for its SHA-256 when available. A **Major intrusion alert** reports trap activity and can appear even when a scan reports zero signature hits. **Needs review** indicates a heuristic or behavior pattern. A **Change** indicates a startup or login change. Check whether an installation, update or other action explains it.
2. **Quarantine…** moves a selected file into a private folder and removes its execute bits, after confirmation and a fresh SHA-256 comparison. It accepts ordinary files up to 256 MiB owned by your user within your home folder, with one hard link and on the same filesystem. The original remains if the hash differs. Quarantine cannot undo prior execution and is not a sandbox. Your account still has access to the file.
3. **Restore…** checks the recorded destination, permissions and content hash and moves a file back with its original permissions. Restore only a file you trust. If another file occupies the original path, restore stops. A restored file may trigger another alert.
4. **Include partial scans** shows oversized files, reported encrypted content and scanner limits. **Check failed** means the scanner could not complete a check. Neither result confirms that the file is safe. Obtain an unencrypted copy from a trusted source or verify the publisher's signature before using an uninspected file.
5. If you suspect a program is already compromising the PC, disconnect it from the network, avoid entering credentials and seek incident-response help. Keep independent, tested backups.

## Mark a detection safe

1. In **Activity**, select a detection. Review the path, reason, fingerprint if present and stated scope. A signature hit deserves independent verification.
2. Choose **Mark safe…** and confirm. Future scans still run. Exact repeats stop generating notifications, active results and scan exit-code warnings. The original evidence remains in **Safe list**. Manual scans can still report different findings or incomplete coverage.
3. Select **Safe list** to see saved decisions, the source of each decision and repeat counts. Select an entry and choose **Undo safe…** to get warnings again. Use **Scan a file…** on Overview for an immediate recheck. Session totals can include earlier hits. A saved decision never moves a file or restores one from quarantine.

| Scope | When a repeat is silenced |
| --- | --- |
| File | The same path, SHA-256, finding type and rule must all match. Changed files, other paths and other rules can still trigger alerts. |
| Process | The same rule, executable path, file metadata and complete captured arguments match. An updated executable or different command can trigger a new alert. |
| Startup | The same entry, action and observed transition between previous and current state match. |
| Event only | Only the selected observation leaves activity. This applies to bulk changes and records without a reliable fingerprint, including mapping alerts and older process alerts. Future occurrences can alert again. |

Coverage errors, scan limits and incomplete signature hits cannot be marked safe. Decisions survive restarts. They apply to both the monitor and manual scans by this desktop user. Each decision affects just one finding. If a file triggered several different rules, review each separately.

## Terminal shortcuts

~~~sh
hearthav status
hearthav alerts -n 50
hearthav alerts --hide-limits
hearthav audit list --safe-only
hearthav scan "$HOME/Documents"
hearthav scan "/path/to/a/file"
hearthav self-test
hearthav quarantine "/path/to/a/file" --sha256 HASH_FROM_SCAN
hearthav vault
hearthav restore ID_FROM_VAULT
hearthav authority status
hearthav authority migrate-ssh --dry-run
hearthav processes --deep
hearthav gui --processes
hearth-ctl run --zone dev "$PWD" -- cargo test
~~~

With Unified protection installed, `hearth-ctl run --zone dev|agent` launches untrusted builds or AI coding agents inside unprivileged Landlock zones without exposing `~/.ssh`, `~/.gnupg`, `~/.aws`, or browser profiles; `hearthav authority` and [org.hearthav.authority.policy](system/org.hearthav.authority.policy) gate high-leverage decisions (`audit mark-safe|undo-safe`, MCP decisions, `hearth-ctl unlock`, and `HearthImmune` thaw/undo/circuit-breaker resets) with optional FIDO2 physical touch or non-cached local Polkit; and `hearthboot-guardian --tpm-device /dev/tpmrm0 --tpm-policy FILE` supports hardware TPM 2.0 measured-boot attestation both with Secure Boot (`ProfileA`/`ProfileB`) and without Secure Boot (`ProfileC` / `MeasuredNoSecureBoot` on UEFI-SB-off and Legacy BIOS).

If your terminal cannot find the command, use `/usr/bin/hearthav` instead. Manual scans return 0 for no unsilenced flags, 1 for a match or review, and 2 for a failure, no files, or incomplete coverage. Code 2 takes precedence when results are mixed. Manual scans load a separate engine and can temporarily use another gigabyte or more of RAM. The main window shows monitor counters separately from manual results. History combines both. Self-test uses only harmless EICAR test data and a clean control. It verifies basic plumbing, with no claim about novel threats.

## Privacy, resources and limits

- File scans run locally. The monitor does not submit files to a cloud service. FreshClam needs network access for updates.
- The [boot monitor](system/hearthav-monitor@.service) runs under `ProtectHome=read-only` (with surgical `ReadWritePaths=` for state, quarantine, and guarded healing targets) and `IPAddressDeny=any` / `IPAddressAllow=localhost`. Its intrusion traps can open a private Unix socket and an IPv4 loopback (`127.0.0.1`) listener. Run `hearthav decoy status` while the monitor is active to check which listeners are running.
- After ten seconds of login grace, the desktop relay wakes on monitor status replacements, normally every two seconds and earlier for new response requests. It combines rapid updates and checks at least every ten seconds while idle. Slow checks or notifications can add delay. Scan limits are available in history.
- Session state lives in ~/.local/state/hearthav with owner-only directory permissions. It includes startup fingerprints, status, alert paths, timestamps, reasons and hashes where relevant. The process monitor stores a fingerprint for eligible observations, without recording raw arguments. Ordinary history is pruned periodically to approximately 5,000 recent entries and 90 days. Active safe decisions keep their source events. The local decision log records changes even after undo. Quarantined files persist separately.
- The boot monitor runs as the enrolled user. Its systemd unit requests a CPU quota of one core and a 3 GiB memory limit. The guided sign-in unit and the portable launcher do not set those limits. The [Landlock](https://docs.kernel.org/userspace-api/landlock.html) worker restricts new file opens to its private temporary directory after loading signatures. The supervisor supplies read-only descriptors. Scanned files are never executed by HearthAV.
- Files over 256 MiB get only a sample check. ClamAV has a 768 MiB expanded-data budget, 25 levels of nesting, 20,000 archive entries and a 60-second engine budget per file. Some formats, internal errors or parser limits can prevent full inspection without an explicit warning. Symbolic links and special files are skipped. Inaccessible folders and dropped events can reduce coverage.
- [Linux inotify](https://man7.org/linux/man-pages/man7/inotify.7.html) observes filesystem events after they occur. A file may execute before an alert. The scanner runs with the configured user’s permissions. Other users, privileged processes, kernel threats, memory-only malware, and files outside the listed scope can go undetected. A same-account process can interfere with the scanner, user history, notification settings or user-owned shortcuts. The system files and independent guard use separate ownership.
- A long first pass is expected for large downloads and archives. **Pending** includes files in progress. Session totals count checks, including repeat checks. A burst of bulk edits, a software update or a restore can legitimately raise an alert.

## Respond to a protection alert

If a critical alert appears, inspect the guard journal first. The app itself could have changed. Critical desktop notifications request no expiry and repeat about every 15 minutes while an issue persists. The desktop controls how notifications appear. The independent guard keeps the latest incident across reboots, including when it recovers while you are logged out. Verify any unexpected change from a trusted copy. See [review and recovery](docs/guides/SECURITY.md#review-and-recovery).

~~~sh
journalctl -u hearthav-guard.service -n 100 --no-pager
journalctl -u "hearthav-monitor@$USER.service" -n 60 --no-pager
systemctl status hearthav-guard.service "hearthav-monitor@$USER.service"
systemctl --user status hearthav-notify.service
/usr/bin/hearthav audit security
/usr/bin/hearthav audit activity --limit 20
~~~

</details>

## Installation and rebuild

<details>
<summary>System package installation on Debian/Pop!_OS</summary>

These steps are for the **single-account system package**. For a standard desktop installation, use [guided setup](#set-up-the-app). To install the system package, use the checksum-based installer below in the `HearthAV/` directory of a freshly extracted [verified archive](docs/guides/VERIFY.md). Keep the supplied native helpers beside the installer. It checks them against the package before asking for administrator access.

Target environment is a single desktop account on amd64 Debian-family Linux with systemd 249+, a graphical systemd session, Python 3.10+, SQLite 3.35+, GTK 3, ClamAV 1.5.x with libclamav.so.12 and Linux Landlock ABI 3+. The account needs a conventional home under /home and a username of up to 31 lowercase letters, digits, underscores or hyphens, starting with a letter or underscore. The installer checks package versions and existing paths. Home and state directories must be owner-controlled with no group or other write permission. Login-unlocked homes may delay scanning.

These are the runtime packages on a compatible APT system. The installer does not fetch them. A fresh system needs the main, daily and bytecode databases before scans can succeed.

~~~sh
sudo apt install clamav clamav-freshclam libclamav12 python3 python3-gi gir1.2-gtk-3.0 librsvg2-common libnotify-bin
~~~

### Before installation

Obtain a trusted copy of the entire release, verify its provenance and compare the archive and package hashes to the release checksums through a trusted channel. A checksum included alongside a download cannot authenticate the publisher. From the extracted HearthAV directory inspect the package and run the unprivileged checks.

~~~sh
sha256sum prebuilt/hearthav_*_amd64.deb
dpkg-deb --info prebuilt/hearthav_*_amd64.deb
dpkg-deb --contents prebuilt/hearthav_*_amd64.deb
python3 -B -m unittest discover -s tests -p 'test*.py'
./hearthav self-test
~~~

### Install the system package

Run the wrapper as your ordinary desktop user inside a graphical session. Replace the placeholder with the verified SHA-256 of the Debian package. The wrapper refuses root invocation and requests sudo internally. Installing the Debian file alone skips the boot setup.

~~~sh
./install.sh --sha256 VERIFIED_PACKAGE_SHA256
/usr/bin/hearthav status
/usr/bin/hearthav audit security
~~~

The installer provisions locked accounts named `hearthav-verify` and `hearthav-shield`. The optional shield stays off until administrator activation. Check the current guard result and journal. The status command reports pending checks and returns 2 during the initial service check window, typically 30 seconds. The installer checks service status and waits up to three additional minutes for a healthy monitor.

### Removal

Disable and stop the optional shield first if enabled. Run `./uninstall.sh` as the same desktop account from a trusted release. It stops the relay and boot services and removes the system package. It keeps user history, quarantine, the locked service accounts and groups, guard state and the system's FreshClam updater.

</details>

### Rebuild from source

Start in the checkout's `HearthAV/` directory as an ordinary user with the runtime dependencies and current ClamAV databases. The first check builds in a temporary directory. Use a private copy for the manual build to keep the shipped helpers and package intact. To rebuild all the downloads together, see [Build the release files](docs/guides/VERIFY.md#build-the-release-files).

~~~sh
sudo apt install build-essential libclamav-dev libssl-dev dpkg-dev
/usr/bin/python3 -IB packaging/check-source.py --core
work=$(mktemp -d)
mkdir "$work/HearthAV"
tar --exclude=./core/target -cf - . | tar -xf - -C "$work/HearthAV"
cd "$work/HearthAV" || exit 1
./packaging/build.sh
./packaging/build-shield.sh
python3 -I -B packaging/package.py
./hearthav --version
dpkg-deb --info prebuilt/hearthav_*_amd64.deb
python3 -B -m unittest tests/audit_policy/test_security.py
~~~

For a separate system core build, follow the [Unified core guide](docs/guides/UNIFIED.md#build-and-check-without-installing).

### Architecture & complexity governance (`HearthScale v1`)

Contributors and auditors can verify the 12-unit 4-stratum DAG, decentralized subsystem manifests, auto-derived 5-edition shipping closure (`shipping_manifest.json`), single-source C/Rust/Python ABI contracts, and TCB freeze directly from the repository root with `python3 HearthAV/tools/gen_docs.py --check`, `python3 HearthAV/tools/hearth_contracts.py --check --verify-c`, and `python3 HearthAV/tools/hearthscale.py audit` (`route`, `sentinel`, `context`, `thermostat`, `rc-compile`). See the [ADR Index](docs/adr/README.md) and the [HearthScale v1 Research Paper](../research/papers/2026-12-27_HEARTHSCALE_V1_COMPLEXITY_GOVERNANCE_PAPER.md).

### Epistemic efficacy auditing (`HearthAudit v1`)

Auditors can run the zero-TCB epistemic auditing engine from the repository root with `python3 HearthAV/tools/hearthaudit.py run --tier S0|S1` (plus `verify-bundle`, `meta-audit`, `ledger {append,verify,status}`, and `elder-report`), enforcing Axiom `A1`–`A10` external-evidence locks, an RFC 6962 Merkle SAV-Audit ledger, structural MinHash disjointness (`AM-67`), and sanitized plain-English reporting. See [ADR-0004](docs/adr/0004-hearthaudit-v1-epistemic-auditing.md), the turnkey [Systemwide Efficacy Test Kit](../benchmarks/systemwide-efficacy/README.md), and the [HearthAudit v1 Research Paper](../research/papers/2026-12-28_HEARTHAUDIT_V1_EPISTEMIC_AUDITING_PAPER.md).

The package builder uses a fixed timestamp for repeatable archives. Compiler and distribution differences can change package hashes. Verify rebuilt artifacts independently. This project is distributed under GPL version 2. The source and license are in this folder. ClamAV comes from the operating system.
