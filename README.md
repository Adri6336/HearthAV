# HearthAV for Linux

HearthAV checks downloads and other files for possible threats. It tells you what it found and lets you decide what to do. Your files stay on your computer.

**HearthAV 4.1 is an unsigned preview.** Only try it on a test computer or virtual machine you can reset. If this is your everyday computer, wait for a verified release. The [signed 4.0.0 release](#signed-400-release-files) is older and has different setup instructions.

## Install the preview

Use **[HearthAV-Setup.run](HearthAV-Setup.run)** for Ubuntu, Debian, Fedora Workstation and SteamOS. If you’re looking at the file on GitHub, choose **Download raw file**. You’ll need internet access during setup.

1. **On a Steam Deck**, choose **Steam → Power → Switch to Desktop** first. On other computers, start from your usual desktop.
2. **Open the folder with the installer.** Right-click the installer, choose **Properties → Permissions** and allow it to run as a program. Open it and choose **Run**. Only run a copy from a source you trust.
3. **Choose your protection.** Check the Linux name at the top. For most people, leave the recommended settings on. Select **Install HearthAV**. Linux may ask for your password more than once to install software and start services.
4. **Wait for the scanner test.** The first download can take several minutes. When the test passes, choose **Open HearthAV**. Later, look for **HearthAV** in your applications menu.

![Setup on Debian with Unified protection and background checks selected](HearthAV/HearthAV-Setup.png)

| Choice | What it does |
| --- | --- |
| **Unified protection** | Recommended on supported 64-bit Intel and AMD PCs. Includes file scanning, extra checks for new programs and a system service that watches for suspicious activity. Your version of Linux determines how much the service can see. |
| **File scanner** | Checks files without installing the system monitoring service. Leave background checks off to scan only when you choose. |
| **Check files in the background when I sign in** | Starts immediately and runs even after you close the window. Checks common folders such as Downloads. |
| **Add a shortcut to my desktop** | Adds an extra way to open the app if your desktop supports icons. |

On **SteamOS**, setup offers the file scanner for your home folder. It keeps SteamOS read-only. Background monitoring and the unified core are unavailable there.

The installer keeps your current firewall rules. It won’t automatically lock files, quarantine downloads or block programs. If you switch from Unified protection to File scanner later, it removes HearthAV’s own service and any firewall rules you added through HearthAV.

If the file opens as text, right-click an empty spot in its folder, choose **Open in Terminal** and paste this one line. Press Enter.

```sh
sh HearthAV-Setup.run
```

If you have the source folder instead, run `sh HearthAV/install.sh` from the folder containing this README. Both start the same setup. Start as your usual user, without `sudo`.

## Your first scan

Choose **Quick scan** to check Downloads, Desktop and local programs. To check a specific download before opening it, choose **Scan a file…**. Use **Scan a folder…** for Documents or another folder.

![HearthAV Overview with three scan choices and background checks off](HearthAV/HearthAV-preview.png)

| What you see | What to do |
| --- | --- |
| **Manual scans only** | You choose when to scan. On Ubuntu, Debian and Fedora Workstation, choose **Start watching** to check for changes while this window stays open. To start checks at sign-in, reopen setup and choose **Update or change**. |
| **No new warnings** | Nothing new was flagged in the files checked. A scan can miss threats. Keep your system updated and back up important files. |
| **Something needs review** | Leave the file closed. Choose **See results** and select the warning in **Activity** for advice. |
| **Scan incomplete** | Check **Activity** for files HearthAV couldn’t fully read. They may be too large, locked or password-protected. |

## Updates and removal

HearthAV gets new threat lists automatically. On SteamOS, open the app while online to let it check. For a new version of the app, close HearthAV, open the new installer and choose **Update or change**. Use the same option to change your settings.

To uninstall, open the installer, choose **Remove…** and then **Remove HearthAV**. Your history, quarantined files and downloaded software stay on your computer. [See exactly what stays](HearthAV/README.md#update-or-remove-the-preview).

## If you get a warning

Keep the file closed while you investigate. **Quarantine…** moves an eligible file into a private folder. It can’t stop a program that is already running. If you’re unsure, choose **Investigate** and ask someone you trust for help. Only use **Mark safe…** after checking the warning independently.

Open **Quick guide** in the app for help or read the [desktop guide](HearthAV/README.md) for restoring files, checking updates, fixing setup problems and removing HearthAV.

## Signed 4.0.0 release files

The original signature covers the older release. It does **not** cover the preview installer or the current source folder. Follow the [verification guide](HearthAV/VERIFY.md) with a key fingerprint from a separate trusted source, then use the [system installation instructions](HearthAV/README.md#installation-and-rebuild) from a fresh copy of the verified archive.

- [4.0.0 archive for compatible x86-64 systems](HearthAV-linux-x86_64.tar.gz) · [Checksums](SHA256SUMS) · [Signature](SHA256SUMS.sig) · [Public key](HearthAV-release.pem)
- [Supplementary recovery tools](HearthAV-offline-tools-x86_64.iso) require a separate trusted operating system. This image cannot start a computer on its own.

## For administrators and contributors

The [installer build guide](HearthAV/README.md#for-administrators-and-developers) and [four VM test results](HearthAV/VM-SETUP.md) cover the guided preview. The separate [desktop build guide](HearthAV/README.md#rebuild-from-source) covers `4.1.0~rc2~dev6.1`.

- [Unified core 0.2.0~dev6.1 and release blockers](HearthAV/UNIFIED.md) · [Managed evaluation](HearthAV/MANAGED.md) · [Legacy core 0.1.0~rc1](HearthAV/CORE.md)
- [Settings and limitations](HearthAV/PROTECTION.md) · [Inspection rules](HearthAV/INSPECTION.md) · [File intake](HearthAV/INTAKE.md) · [Local Firefox checks](HearthAV/WEB.md)
- [Private reports and audit tools](HearthAV/AUDIT.md) · [Example reports](HearthAV/example-report/) · [Recovery](HearthAV/RECOVERY.md) · [Protecting backups](HearthAV/PRESERVATION.md)
- [Security review](HearthAV/SECURITY.md) · [Defense audit](HearthAV/DEFENSE-AUDIT.md) · [Rollout evidence](benchmarks/rollout.md) · [GNU GPL v2](HearthAV/LICENSE)

### Next-generation `HearthProbe` deep inspection & security research

HearthAV enables **`HearthProbe`** by default across both the main Python scanner (`HearthAV/scanner.py` + `HearthAV/hearthprobe*.py`) and the sandboxed Rust scan worker (`HearthAV/core/crates/hearth-probe/` inside Landlock+seccomp `hearth-scan-worker`), alongside hardened APT intrusion correlation (`hearth-fusion`), anti-poisoning local learning (`adaptive.py`), and eBPF/firewall fixes (`sensor.bpf.c`, `net_lsm.bpf.c`).

- [Master Research Report (Rounds 0–5 Red-Team vs Blue-Team R&D)](research/RESEARCH_REPORT.md) · [Future Tests & Validation Roadmap](research/FUTURE_TESTS.md) · [Research Directory & Reproducible Benchmarks](research/README.md)
