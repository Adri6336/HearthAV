<div align="center">
  <img src="HearthAV/system/hearthav.svg" width="92" alt="HearthAV flaming shield logo">
  <h1>HearthAV for Linux</h1>
  <p><em>Ar Lorg D&#243;chais</em></p>
  <p><b>Free, open-source antivirus for Linux.</b><br>
  Checks disguised files, explains copied terminal commands, inspects running processes, watches network traffic, and includes an offline rescue scanner. Everything runs locally on your machine.</p>

  <p>
    <a href="#why-hearthav-exists"><img src="https://img.shields.io/badge/Privacy-100%25%20Local-1f6237?style=flat-square" height="20" alt="Privacy: 100% Local"></a>&nbsp;
    <a href="#supported-linux-systems"><img src="https://img.shields.io/badge/Platform-Linux-1e3a5f?style=flat-square" height="20" alt="Platform: Linux"></a>&nbsp;
    <a href="#will-my-computer-run-hearthav"><img src="https://img.shields.io/badge/Release-4.1.0~rc2-9a3412?style=flat-square" height="20" alt="Release: 4.1.0~rc2"></a>&nbsp;
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--2.0--only-243040?style=flat-square" height="20" alt="License: GPL-2.0-only"></a>
  </p>

  <p>
    <a href="#install-hearthav"><b>Install</b></a> &middot;
    <a href="#how-hearthav-protects-you">How It Protects You</a> &middot;
    <a href="#live-screenshots">Screenshots</a> &middot;
    <a href="#will-my-computer-run-hearthav">Hardware Fit</a> &middot;
    <a href="#personalize-hearthav">Personalize</a> &middot;
    <a href="#honest-limits">Limits</a> &middot;
    <a href="end-user%20HearthAV%20whitepaper.pdf">User Guide (PDF)</a> &middot;
    <a href="#for-administrators-auditors-and-developers">For Developers</a>
  </p>
</div>

<br>

<p align="center">
  <img src="HearthAV/docs/whitepaper/user_screenshots/user_ss1_overview.png" alt="HearthAV Overview window in the refreshed Luna XP theme showing Background checks are on, six green status tiles (Watching, Active, Balanced, Current, Verified, Ready), 1,456 files checked, and one-click Quick scan, Scan a file, Scan a folder, and Offline scan controls" width="860"><br>
  <sub><b>HearthAV Overview</b> in the refreshed <a href="#personalize-hearthav">Luna XP theme</a> (Desktop <code>4.1.0~rc2~dev6.4.5</code>, Unified Core <code>0.2.0</code>), showing six active status tiles and one-click scan controls.</sub>
</p>

<br>

<table align="center">
  <tr>
    <td align="center" width="25%"><b>0 uploads</b><br><sub>File, command, and log checks stay on your computer</sub></td>
    <td align="center" width="25%"><b>~0.1 to 0.5 GB</b><br><sub>Memory for HearthAV's own shields, before loading ClamAV</sub></td>
    <td align="center" width="25%"><b>0.0 J/hr idle</b><br><sub>On-request inspectors use no power until you click them</sub></td>
    <td align="center" width="25%"><b>GPL-2.0-only</b><br><sub>Free and open source with no account, ads, or subscription</sub></td>
  </tr>
</table>

<br>

> [!WARNING]
> **Active R&D, pre-release (`Desktop 4.1.0~rc2~dev6.4.5`, `Unified Core 0.2.0`):** No release has been published yet. Please treat installs as testing and review builds rather than daily-driver protection. Results in this README come from maintainer-run lab tests and isolated virtual machines. No independent third-party security firm has audited HearthAV yet, and no multi-week physical laptop battery study has been published. Keep Linux updated, use a password manager with two-factor authentication, and keep an unplugged backup of files you cannot lose.

<sub><b>Ongoing data collection:</b> A separate secondary audit is underway in <a href="https://github.com/Adri6336/HearthAV-Research-Data">HearthAV-Research-Data</a>, collecting scan and ambient data from real VMs running benign Linux distributions alongside pentesting distributions like Kali Linux and ParrotSec. As of now, HearthAV has not been developed or tuned against this dataset.</sub>

---

## Why HearthAV exists

Most people run Linux because it is fast, respects privacy, and stays out of the way. That gets harder when cheap AI tools let attackers churn out slightly tweaked malware scripts, tuck runnable code inside ordinary PDFs or archives, and write convincing copy-paste terminal lures. Classic signature lists miss fresh edits. Cloud scanners solve some of that by sending your private files to outside servers, and big local language models chew through RAM and laptop battery. HearthAV takes a middle path with readable local rules, isolated scan workers, and an offline rescue drive.

Almost every check inside HearthAV is deterministic: pattern rules and file-format parsing. Only three small local helpers adapt over time. Those are an 804-byte rapid-tamper detector, per-app behavior models with 137 adjustable numbers each, and a lightweight score combiner. Nothing leaves your computer, and no large language model runs in the background.

For deeper reading, two companion PDFs cover the project at different levels:

| Companion Whitepaper | Best For |
| :--- | :--- |
| <a href="end-user%20HearthAV%20whitepaper.pdf"><b>Plain-English End-User Whitepaper (PDF)</b></a> | Everyday Linux users who want clear explanations, analogies with explicit limits, diagrams, and live screenshots. |
| <a href="expert%20HearthAV%20whitepaper.pdf"><b>Expert Technical Whitepaper (PDF)</b></a> | Administrators, auditors, and researchers looking for architecture diagrams, formal proofs, hardware tables, and 146 citations. |

---

## How HearthAV protects you

HearthAV splits its work across five local shields that share short signals right on your machine. A single mild quirk rarely triggers a block, so false alarms stay low. When two independent checks agree on a threat, HearthAV can stop or quarantine it before it spreads.

<p align="center">
  <img src="HearthAV/docs/whitepaper/user_figures/ufig3_five_everyday_shields.svg" alt="Diagram showing five local HearthAV shields feeding a plain-English clue combiner on your computer with zero cloud uploads and zero giant AI model" width="840"><br>
  <sub>The five local shields pass clues to a score combiner on your computer. (<a href="HearthAV/docs/whitepaper/user_figures/ufig3_five_everyday_shields.pdf">Vector PDF</a>)</sub>
</p>

| Shield | What it guards | What it does |
| :--- | :--- | :--- |
| **1. Downloads & files** (`HearthProbe` + optional ClamAV) | Downloads, attachments, archives, AI/ML model files | Verifies true file types, unpacks nested archives in memory, and catches hidden scripts even after a file is renamed or tweaked. |
| **2. Terminal commands** (`Bash Inspector` / `HearthShell v4`) | Copy-pasted shell commands | Flags risky one-liners before you hit Enter, clears the clipboard, walks through each step, and suggests a safer command. |
| **3. Running apps & memory** (`HearthProc v1` + `HearthMem`) | Active processes and live memory | Explains what is running when you ask (`0.0 J/hr` idle). Spots disguised binaries or modified memory and notes what could not be read. |
| **4. Network & startup guardrails** (`HearthWall v2` + `HearthGate`) | Network traffic, startup paths, AI coding zones | Adds OS-level guardrails, spots slow probing scans, and hides sensitive folders like `~/.ssh` and cloud keys from confined tools. |
| **5. Decoy files & offline rescue** (`HearthImmune` + `HearthRescue v2`) | Home folders, rollback, deep OS checks | Watches harmless canary files for rapid ransomware-style edits, helps restore touched files, and boots a read-only rescue scanner outside your OS. |

### How files are scanned safely

A rigged PDF, photo, or archive can exploit a scanner that opens it with broad permissions. HearthAV avoids that by handing a single read-only file handle to a disposable worker. That worker has no network access, no directory browsing, a hard memory cap, and no ability to execute newly written code. It returns a short verdict and exits.

> [!NOTE]
> Worker isolation protects a healthy Linux system against malicious downloads and pasted scripts. It cannot help if someone already compromised your firmware or OS before HearthAV started. For that case, boot **HearthRescue** from a clean USB drive (shown below).

<details>
<summary><b>CLI entry points, GNOME Wayland setup &amp; technical research papers</b></summary>

* **GNOME Wayland clipboard setup:** When you enable Bash Inspector, setup installs and turns on the HearthAV GNOME extension. Sign out and back in after installing or updating so GNOME loads it.
* **Optional terminal commands:**
  * `hearthav inspect-cmd "<command>"` explains a command without running it. It stays offline unless you pass opt-in flags like `--fetch-remote` or `--expand-chain`.
  * `hearthav processes` / `hearthav processes --deep` / `hearthav gui --processes` inspects running processes on request.
  * `hearthav deep-probe <path>` runs deep structural, XOR, and AI/ML artifact inspection on one file.
  * `hearthav decoy status` reports canary file coverage in your home folder.
  * `hearthav mcp` starts an optional read-only MCP server with paths and raw messages redacted by default.
* **Technical benchmarks & Red-Team audit history:** Full ablations, kernel details, and adversarial audit logs live in the [HearthAV Research Hub](research/README.md) and the <a href="expert%20HearthAV%20whitepaper.pdf">Expert Technical Whitepaper (PDF)</a>.

</details>

---

## Live screenshots

All screenshots below come from live HearthAV code (`Desktop 4.1.0~rc2~dev6.4.5`, refreshed Luna XP theme). The Bash Inspector and Processes captures show real output from an air-gapped Linux `6.8.0-163-generic` QEMU/KVM virtual machine.

### Activity & Quarantine

Flagged items explain why they were held back, and unreadable or password-protected archives stay marked **Not checked**. Nothing is deleted automatically. **Export**, **Mark safe**, and **Restore** are right in the view if you want to share a report or recover a file.

<p align="center">
  <img src="HearthAV/docs/whitepaper/user_screenshots/user_ss2_activity.png" alt="HearthAV Activity page in the refreshed Luna XP theme showing a quarantined disguised PDF script, a password-protected zip marked Not checked, and a flagged terminal command with Investigate, Deep Probe File, Export, Mark safe, Dismiss, and Restore buttons" width="840"><br>
  <sub><b>Activity</b> page showing local examples: automatic quarantine waits for independent checks to agree, and Restore stays available if you trust a file.</sub>
</p>

### Bash Inspector (stopping copy-paste terminal traps)

When you copy an unfamiliar command from a forum or blog, HearthAV opens a side drawer without stealing focus or running a single character of it. Here it inspects a live `curl -kfsSL ... | sudo bash` lure, flags the disabled certificate check and root execution, estimates the blast radius, and offers a safer download-first command.

<p align="center">
  <img src="HearthAV/docs/whitepaper/user_screenshots/user_ss3_bash_drawer.png" alt="HearthAV Bash Inspector drawer in the refreshed Luna XP blue theme flagging a critical remote-pipe-to-sudo command with blast radius, safer alternative, four numbered plain-English steps, Inspect remote chain button, and green Discard command button" width="380"><br>
  <sub><b>Bash Inspector</b> drawer (Luna XP blue) running <code>HearthShell v4</code> analysis in an air-gapped Linux 6.8 virtual machine.</sub>
</p>

### Processes (`HearthProc v1`, 0.0 J/hr idle)

**Processes** uses no background power until you click **Inspect processes**. Pass 1 builds the process tree in roughly 40 to 100 ms. Pass 2 checks unique binaries and live memory, spelling out why any flagged row looks unusual.

<p align="center">
  <img src="HearthAV/docs/whitepaper/user_screenshots/user_ss4_processes.png" alt="HearthAV Processes window in the refreshed Luna XP theme displaying 77 live guest processes from a Linux 6.8 virtual machine, Tree 43 ms, Deep 188 ms, 0.0 J/hr idle, and PID 132 highlighted High risk with a plain-English contrast reason" width="840"><br>
  <sub><b>Processes</b> view showing 77 processes from a Linux 6.8 virtual machine (tree in 43 ms, deep checks in 188 ms, <code>0.0 J/hr</code> idle).</sub>
</p>

### Offline Rescue (`HearthRescue v2`)

An already-compromised operating system cannot reliably scan itself. **HearthRescue** boots a clean, read-only Debian Live environment outside your main OS, keeps networking turned off, and mounts your drive read-only. It also monitors CPU, drive temperature, and battery level so long scans can pause safely.

<p align="center">
  <img src="HearthAV/docs/whitepaper/user_screenshots/user_ss6_rescue.png" alt="HearthAV Rescue v2 offline kiosk showing the glowing shield logo, brushed metal backdrop, thermal and power telemetry strip, read-only ext4 volume selector, Full Deep mode selector, and Start read-only scan button" width="840"><br>
  <sub><b>HearthRescue v2</b> offline kiosk with read-only drive selection, <b>Full Deep</b> / <b>Quick Forensic</b> modes, and CPU, NVMe, and battery monitoring.</sub>
</p>

---

## Install HearthAV

> [!TIP]
> Run the installer as your **regular user** (do not put `sudo` in front of it). It asks for your password only when Linux needs permission to install packages or start services.

1. **Open a terminal.** On a Steam Deck, switch to **Desktop Mode** first (**Steam &rarr; Power &rarr; Switch to Desktop**).
2. **Download HearthAV and run the guided installer:**

   ```sh
   git clone https://github.com/Adri6336/HearthAV.git
   cd HearthAV
   ./install-hearthav.sh
   ```

   *No `git` installed?* Click **Code &rarr; Download ZIP** above, unzip it, open a terminal inside the folder, and run `bash -p install-hearthav.sh`.

3. **Review your shields in `LunaTUI v1`.** Move around with `Tab`, arrow keys, `Space`, and `Enter`, or use your mouse. The default Quiet Shield options are pre-selected (Enhanced monitoring stays off to save battery). Fresh installs open in **Luna XP**; pass `--theme classic` for Hearth Classic. Upgrades keep your saved theme and opt-outs.
4. **Wait for the first self-test.** Downloading the initial threat database and building the scanner takes a few minutes. Once the built-in test scan passes, the [Orbit welcome chime](HearthAV/system/orbit.wav) plays once (unless muted) and **HearthAV** shows up in your Applications menu.

<p align="center">
  <img src="HearthAV/docs/whitepaper/user_screenshots/user_ss5_lunatui.png" alt="LunaTUI v1 terminal installer rendered inside a live KVM Linux 6.8 virtual machine showing the refreshed Luna XP protection options checklist on top and the Installation Complete dialog with clickable Ways to give support links on the bottom" width="760"><br>
  <sub><b>LunaTUI v1</b> captured inside a QEMU/KVM Linux 6.8 virtual machine: protection checklist (top) and completion dialog with optional <i>Ways to give</i> links (bottom).</sub>
</p>

### Will my computer run HearthAV?

HearthAV's own shields use little memory (roughly **0.1 to 0.5 GB** of RAM). Most of the RAM requirement comes from the full **ClamAV** signature database (~**1.0 to 1.2 GB** per resident scanner worker, plus headroom when two checks overlap).

| Mode | Minimum RAM | Recommended RAM | Storage &amp; Linux requirements |
| :--- | :--- | :--- | :--- |
| **Portable CLI** *(on-demand only)* | 2 GB | 4 GB | ~250 to 350 MB free disk. No background service. Linux 5.13+. |
| **Standard Desktop + Unified Core** | 4 GB | 8 GB+ | ~1.2 to 1.5 GB free disk. 2+ 64-bit cores. Linux 6.8+ recommended for full kernel guards. |
| **HearthRescue: Quick Forensic** | ~2 GB *(code-derived)* | 4 GB | &ge; 1 GB spare USB drive. Zero ClamAV workers loaded. UEFI, Secure Boot off during rescue. |
| **HearthRescue: Full Deep** | ~4 GB | 6 to 8 GB *(VM-tested: 8 GB)* | &ge; 1 GB spare USB drive. 1 worker below 16 GB RAM, 2 workers at 16 GB+. Swap disabled during rescue. |

<p align="center">
  <img src="HearthAV/docs/whitepaper/user_figures/ufig5_memory_and_hardware_guide.svg" alt="Horizontal bar chart comparing memory needs across HearthAV modes from ~0.1 to 0.5 GB for HearthAV's own shields up to 4 GB min and 8 GB recommended with ClamAV enabled" width="820"><br>
  <sub>Memory requirements by mode. (<a href="HearthAV/docs/whitepaper/user_figures/ufig5_memory_and_hardware_guide.pdf">Vector PDF</a>)</sub>
</p>

### Supported Linux systems

| Linux distribution | Support |
| :--- | :--- |
| **Pop!_OS**, **Ubuntu** (24.04, 26.04, or 22.04 with HWE 6.8+), **Debian 13**, **Linux Mint**, **elementary OS**, **Zorin OS**, **KDE neon** | Full desktop app, background checks, Bash Inspector (`x86_64`), Unified protection, and Debian Live Rescue (one-time staging requires UEFI + `systemd-boot`; USB works standalone). |
| **Fedora Workstation**, **RHEL / Rocky / AlmaLinux 9 &amp; 10** *(EPEL ClamAV on EL)* | Full desktop app, background checks, and Unified protection. With SELinux enforcing, Linux keeps firewall control and HearthWall runs in observe mode. |
| **Arch Linux**, **EndeavourOS**, **CachyOS**, **Manjaro** | Full desktop app, background checks, and Unified protection (`pacman` + `systemd-boot` / Arch BLS / GRUB2). |
| **openSUSE Tumbleweed / Slowroll / Leap** | Full desktop app, background checks, and Unified protection (`zypper` + GRUB2/BLS). |
| **Steam Deck (SteamOS)** | Home-folder offline scanner inside a separate container in Desktop Mode. Leaves the SteamOS system image untouched. |
| **Immutable / atomic Linux &amp; older kernels** | Fedora Silverblue / Kinoite / Bazzite and NixOS use **Portable mode** ([`PORTABLE.md`](HearthAV/docs/guides/PORTABLE.md)). Older kernels (like stock Debian 12 / Linux 6.1) still run basic scans; updating to Linux 6.8+ unlocks full kernel guards. |

<details>
<summary><b>What each installer option does</b></summary>

| Option | What it does |
| :--- | :--- |
| **Unified protection** | Adds file scanning, extra checks for new programs, and the background system service (`hearthd`). |
| **HearthWall / BPF LSM** | Turns on kernel-level network and program guards in your bootloader when supported. |
| **HearthGate blocking in `~/Downloads`** | Checks programs launched from `~/Downloads` and its subfolders before they run. |
| **Check files in the background at sign-in** | Watches folders like `~/Downloads` even when the HearthAV window is closed. |
| **Enhanced monitoring** *(off by default)* | Checks files and running apps more often, using more CPU and battery. |
| **Bash clipboard inspector** | Reviews copied terminal commands locally on `x86_64` and clears the clipboard while you decide. |
| **Quarantine confirmed downloads** | Moves a download to quarantine only after two independent checks agree. Restore anytime from **Activity**. |
| **Pause matching apps for five seconds** | Briefly pauses a matching native program after the same two-check confirmation. Never deletes or permanently locks an app. |
| **HearthImmune baseline and recovery** | Places decoy canary files, watches for rapid edits, and keeps shadow copies for rollback (`--no-immune-heal` to opt out). |
| **Quiet Shield kernel hardening** | Applies desktop-safe kernel settings while keeping Flatpak, Chrome, Firefox, and Steam sandboxes working (`--no-sysctl` to opt out). |
| **HearthAV Rescue (Debian Live)** | Saves a bootable ISO at `~/HearthAV-Rescue/HearthAV-Rescue-amd64.iso` without touching plugged-in USB drives (`--no-rescue` to skip). |
| **Add a shortcut in `~/Desktop`** | Adds a launcher on your Desktop if that folder exists. |

</details>

<details>
<summary><b>Useful installer flags, updates, and uninstalling</b></summary>

* **Preview without changing anything:** `./install-hearthav.sh --check`
* **Open the graphical GTK setup window:** `./install-hearthav.sh --gui`
* **Skip Rescue ISO (faster, no Docker needed):** `./install-hearthav.sh --no-rescue`
* **Build or refresh Rescue later:** `./install-hearthav.sh --install-rescue`
* **Opt out of individual defaults:** `--no-sysctl`, `--no-immune-heal`, `--no-wall`, `--no-gate`
* **Switch installer &amp; fresh-install theme:** `--theme xp|classic` (or `NO_COLOR=1` / `--ascii` for plain terminals)
* **Update HearthAV:** Close the app, run `git pull`, and run `./install-hearthav.sh` again. Saved settings carry over.
* **Uninstall (keep history &amp; quarantine):** `./install-hearthav.sh --uninstall`
* **Full uninstall (remove everything &amp; revert boot settings):** `./install-hearthav.sh --purge`

</details>

---

## Everyday use

You can run a **Quick scan**, **Scan a file**, or **Scan a folder** straight from **Overview** without changing any settings. The status symbol in the bottom bar matches **Overview**:

| Symbol | Status | What to do |
| :---: | :--- | :--- |
| **&#9679;** | **Protection active** | Background protection is running normally. Nothing to do. |
| **&#9675;** | **Manual mode** | Scans run when you start them. Click **Quick scan**, **Start watching**, or rerun `./install-hearthav.sh` for sign-in checks. |
| **&#9670;** | **Needs attention** | Something looked unusual, or a file was password-protected, oversized, or unreadable. Leave it closed and open **Activity**. |
| **&#9650;** | **Action required** | A confirmed threat or high-priority alert. Leave the file closed and review **Activity** right away. |

A green "0 threats found" result only covers files HearthAV could actually read. Password-protected archives, damaged containers, and permission-blocked folders are labeled **Not checked** or **Incomplete** instead of clean.

---

## Personalize HearthAV

Open **Tools &rarr; Appearance** to pick your theme, artwork, and sounds. Changes apply right away for your account without touching protection settings.

[![Bash Inspector showing the same photo-copy steps in Hearth Classic, Frutiger Aero, Neon, Desktop 98, Tangerine, Midnight Hi-Fi and Luna XP](HearthAV/docs/images/HearthAV-Inspector-Themes.png)](HearthAV/docs/images/HearthAV-Inspector-Themes.png)

[View full-size comparison](HearthAV/docs/images/HearthAV-Inspector-Themes.png) &middot; [Interactive offline gallery (ZIP, 7.1 MB)](research/personalization/reports/HearthAV-Bash-Inspector.zip) &middot; [Appearance &amp; sound guide](HearthAV/docs/guides/APPEARANCE.md)

| Theme | Artwork | Sound bank |
| :--- | :--- | :--- |
| **Luna XP** *(fresh-install default)* | [Rolling hills](HearthAV/system/scene-xp.jpg) | Daybreak |
| Hearth Classic | [Cast enamel](HearthAV/system/scene-classic.jpg) | First Light |
| Frutiger Aero | [Morning dew](HearthAV/system/scene-aero.jpg) | Dew Drop |
| Neon | [Liquid chrome](HearthAV/system/scene-y2k.jpg) | Pixel Flash |
| Desktop 98 | [Home key](HearthAV/system/scene-desk98.jpg) | Dial Tone |
| Tangerine | [MiniDisc](HearthAV/system/scene-tangerine.jpg) | Jelly Keys |
| Midnight Hi-Fi | [Receiver](HearthAV/system/scene-hifi.jpg) | Silver Disc |

Preview sounds anytime in **Appearance** (21 events, 8 sound banks, or **Silent**): [listen to four Daybreak chimes](research/personalization/reports/daybreak.wav) or [compare five scan-finished chimes](research/personalization/reports/scan-finished.wav).

<details>
<summary><b>See the theme picker with Luna XP selected</b></summary>

![The seven theme tiles, matching artwork, unchecked Use as background option and Daybreak sound bank](HearthAV/docs/images/HearthAV-Appearance.png)

</details>

---

## Honest limits

No antivirus catches everything. HearthAV handles disguised files and risky commands well, while phishing pages and password habits still depend on you.

| Threat or situation | How HearthAV helps | What it cannot guarantee |
| :--- | :--- | :--- |
| **Disguised downloads** *(PDFs, images, zips, scripts)* | Combines optional ClamAV signatures with `HearthProbe` structure checks inside an isolated worker. | Encrypted zips, damaged archives, and oversized files are marked **Not checked** instead of clean. |
| **Copy-paste "ClickFix" hacking lures** | Bash Inspector clears your clipboard, reveals hidden characters, and explains each step. | A very fast paste can beat the drawer, and clipboard history apps may keep a copy. |
| **Fileless &amp; in-memory threats** | `HearthMem` and `HearthProc v1` check live executables, memory changes, and loaded libraries without pausing apps. | Under default Linux desktop privacy limits, byte-level reads of unrelated sibling apps are restricted. Deep rootkits require offline **HearthRescue**. |
| **Ransomware &amp; folder snooping** | Canary decoy files and `HearthImmune` flag rapid edits early and help roll back touched files. | Always keep an **unplugged backup** of irreplaceable photos and records. |
| **Network scans &amp; probes** | `HearthWall v2` spots slow scans and suspicious probes with minimal battery cost and without decrypting HTTPS. | Default observe/auto behavior depends on kernel support and SELinux policy; brand-new websites can still look normal. |
| **Phishing &amp; social engineering** | Can block known bad addresses when network guards are active. | Cannot stop you from typing a real password or bank code into a brand-new fake login page. Use a password manager and 2FA. |
| **Admin password &amp; firmware tampering** | Flags odd system changes and offers offline **HearthRescue** from a clean USB drive. | Once you enter your password for an unfamiliar script, Linux obeys you. Hardware and firmware chip attacks are outside what OS software can stop. |

<details>
<summary><b>Common questions &amp; troubleshooting</b></summary>

* **Why did Linux ask for my password?** Installing ClamAV packages and optional system services needs administrator approval. Linux hides typed password characters in a terminal, so type it and press **Enter**.
* **Why does the first install take several minutes?** Downloading the initial threat database and compiling components depend on your internet speed and CPU. Keep the terminal open until the self-test finishes.
* **How do I test that scanning works?** Open **Quick guide &rarr; Test scanner**. It uses harmless industry-standard test data and never touches personal files.
* **Why does Rescue need Secure Boot off?** The current Debian Live Rescue ISO (`HearthAV-Rescue-amd64.iso`) is unsigned, so UEFI Secure Boot must be turned off temporarily when booting it from USB.
* **Why are there decoy files in my home folder?** On native Linux (not SteamOS), HearthAV places harmless canary files to catch ransomware or credential stealers early. Check status with `hearthav decoy status`.
* **Where do I ask for help?** Open **Quick guide** inside the app or file an issue on [GitHub Issues](https://github.com/Adri6336/HearthAV/issues) with your Linux version and a screenshot or exported report (check it for private paths first).

</details>

---

## Ways to give

HearthAV is free under GPL-2.0-only. If it helps protect your computer, please consider giving back:

* **Support HearthAV development:** [GitHub Sponsors](https://github.com/sponsors/Adri6336) &middot; [Buy Me a Coffee](https://buymeacoffee.com/spacecowgoesmoo) &middot; [Cash App ($TechPriest49)](https://cash.app/$TechPriest49)
* **Support victims of abuse and violation:** [Donate directly to RAINN](https://give.rainn.org/donate)

---

## For administrators, auditors, and developers

HearthAV is written in Python (`HearthAV/src/`), Rust (`HearthAV/core/`), C11 (`HearthAV/native/`), and eBPF (`HearthAV/core/bpf/`, `HearthAV/confinement/`), with systemd units, Polkit policies, and AppArmor profiles under [GNU GPL v2.0](LICENSE).

| Resource | Purpose |
| :--- | :--- |
| <a href="end-user%20HearthAV%20whitepaper.pdf">End-User Whitepaper (PDF)</a> | End-user guide with diagrams and live screenshots |
| <a href="expert%20HearthAV%20whitepaper.pdf">Expert Technical Whitepaper (PDF)</a> | Full architecture, equations, hardware table, and 146 citations |
| [DEVELOPMENT.md](DEVELOPMENT.md) | Engineering contract, security invariants, and verification commands |
| [ARCHITECTURE_INDEX.md](HearthAV/docs/generated/ARCHITECTURE_INDEX.md) | Auto-generated subsystem graph and codebase metrics |
| [TRUST_BOUNDARIES.md](HearthAV/docs/generated/TRUST_BOUNDARIES.md) | Systemd capabilities, Polkit actions, and AppArmor profiles |
| [ABI_IPC_BPF_LEDGER.md](HearthAV/docs/generated/ABI_IPC_BPF_LEDGER.md) | Kernel hooks, C wire contracts, IPC sockets, and FFI bridges |
| [SUBSYSTEM_MAP.md](HearthAV/docs/generated/SUBSYSTEM_MAP.md) | Full module, crate, binary, and systemd unit inventory |
| [CLI_AND_POLICY_SURFACE.md](HearthAV/docs/generated/CLI_AND_POLICY_SURFACE.md) | Live `hearthav` / `hearth-ctl` commands and preference schema |
| [ADR Index](HearthAV/docs/adr/README.md) | Architecture Decision Records for the 12-unit DAG, parity regimes, TCB freeze, ABI contracts, and `HearthAudit v1` epistemic auditing (`ADR-0004`) |
| [Systemwide Efficacy Test Kit](benchmarks/systemwide-efficacy/README.md) | Turnkey 72-metric efficacy & safety test suite (`HearthAudit v1`, KVM, Rust, benchmarks, and `P1`–`P8` protocols) |
| [HearthAV Research Hub](research/README.md) | Corpora, scorecards, and historical R&amp;D papers (see note below) |

<details>
<summary><b>Research paper index (R&amp;D archive, check discrepancy callouts)</b></summary>

For current production invariants, prefer live code, `HearthAV/docs/generated/`, and the audited <a href="expert%20HearthAV%20whitepaper.pdf">Expert Technical Whitepaper (PDF)</a>. Five older research papers include top-of-file post-audit discrepancy notes where live code diverged from draft text.

* [HearthShell v3](research/papers/2026-12-25_HEARTHSHELL_V3_BASH_INSPECTOR_RESEARCH_PAPER.md) &middot; [HearthShell v4](research/papers/2026-12-25_HEARTHSHELL_V4_MOVED_GOALPOST_DEFENSE_PAPER.md)
* [Custom Scanner v5](research/papers/2026-12-25_HEARTHAV_CUSTOM_SCANNER_V5_RESEARCH_PAPER.md) &middot; [HearthProbe Deep v1](research/papers/2026-12-27_HEARTHPROBE_DEEP_V1_RESEARCH_PAPER.md)
* [HearthMem v1](research/papers/2026-12-25_HEARTHAV_MEMORY_INSPECTOR_V1_RESEARCH_PAPER.md) &middot; [HearthProc v1](research/papers/2026-12-27_HEARTHPROC_V1_PROCESS_INSPECTOR_RESEARCH_PAPER.md)
* [HearthImmune ML v2](research/papers/2026-12-25_HEARTHIMMUNE_ML_V2_LIQUID_BATTERY_PAPER.md) &middot; [HearthWall v2](research/papers/2026-12-26_HEARTHWALL_V2_ADAPTIVE_DECEPTIVE_FIREWALL_PAPER.md)
* [HearthMesh v1](research/papers/2026-12-26_HEARTHMESH_V1_COHESIVE_APT_DEFENSE_PAPER.md) &middot; [HearthMesh v2](research/papers/2026-12-27_HEARTHMESH_V2_AUTONOMOUS_AI_APT_BATTERY_ORCHESTRATION_PAPER.md)
* [HearthSetup v1](research/papers/2026-12-26_HEARTHSETUP_V1_FORTRESS_INSTALLER_PAPER.md) &middot; [LunaTUI v1](research/papers/2026-12-27_HEARTHAV_LUNATUI_V1_DYNAMIC_WINDOWED_INSTALLER_PAPER.md)
* [Quiet Shield v1](research/papers/2026-12-27_HEARTHAV_QUIET_SHIELD_PHASE1_RESEARCH_PAPER.md) &middot; [Silent Silicon v1](research/papers/2026-12-27_HEARTHAV_SILENT_SILICON_PHASE2_RESEARCH_PAPER.md)
* [HearthRescue v2](research/papers/2026-12-27_HEARTHRESCUE_V2_OFFLINE_FORENSICS_BATTERY_PAPER.md) &middot; [Desktop Personalization](research/papers/2026-12-26_HEARTHAV_DESKTOP_PERSONALIZATION.md)
* [HearthScale v1](research/papers/2026-12-27_HEARTHSCALE_V1_COMPLEXITY_GOVERNANCE_PAPER.md) (12-unit DAG, polyglot fitness ratchets, ABI contracts, and AI-era operating model)
* [HearthAudit v1](research/papers/2026-12-28_HEARTHAUDIT_V1_EPISTEMIC_AUDITING_PAPER.md) (72-metric epistemic auditing, RFC 6962 Merkle SAV-Audit ledger, structural MinHash, and CIRS-coupled live probes)

</details>
