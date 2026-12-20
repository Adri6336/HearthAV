# HearthAV for Linux

HearthAV checks downloads and other files for possible threats. It tells you what it found and lets you decide what to do. Your files stay on your computer.

**HearthAV 4.1 preview (`4.1.0~rc2~dev6.2`) is the default build.** Use it on a test computer or virtual machine you can reset. [Verify your download](HearthAV/VERIFY.md) before running it. The release uses a new one-time signing key.

Already running the 4.0 or dev6.1 system package? Follow the [system upgrade instructions](HearthAV/README.md#installation-and-rebuild). The guided installer keeps system installations separate.

The signed installer and desktop package include the [Ar Lorg Dóchais interface](HearthAV/DESIGN-AUDIT.md) shown below.

## Install the preview

Use **[HearthAV-Setup.run](HearthAV-Setup.run)** for Ubuntu, Debian, Fedora Workstation and SteamOS. If you’re looking at the file on GitHub, choose **Download raw file**. You’ll need internet access during setup.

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

## Review copied Bash commands

On 64-bit Intel and AMD computers, turn on **Protection → Bash inspector** and choose **Save settings**. It’s off by default. Try copying `ls -la` to see the drawer slide in from the right.

HearthAV clears the active clipboard while it checks a recognized command locally. It never runs the command. **Close and Copy** restores the original text, including any hidden characters or line breaks. You can use it while the spinner is running to skip the review. **Close and Discard** leaves the clipboard empty. Copying something else replaces the pending review.

![HearthAV flags a command that would download and run code with administrator privileges](HearthAV/HearthAV-Bash.png)

The installed inspector checks copies across apps, even with the main window closed, on X11 and Wayland desktops with clipboard-manager support. If **Protection** offers **Install GNOME extension**, use it, sign out and back in, then enable **HearthAV Bash inspector** in GNOME Extensions. A fast paste can get ahead of the check, and clipboard managers may retain a copy. See [setup and limits](HearthAV/PROTECTION.md#bash-inspector).

## Sounds and offline scanning

**First Light** is the default voice for the Ar Lorg Dóchais desktop. Open **Protection → Notification sounds** to preview 21 cues, change banks or choose **Silent**. [See the sound controls](HearthAV/HearthAV-Sounds.png).

**[HearthAV Rescue](HearthAV/RESCUE.md)** is the graphical Debian Live scanner. Start it from a UEFI USB drive or choose **Offline scan → Prepare Rescue…** with the companion and live image packages installed. Choose one Linux volume, unlock LUKS when prompted and review the read-only scan. Desktop launches can return an encrypted report. This unsigned preview is for test systems. See the [encrypted Pop!_OS retest and findings](HearthAV/VM-RESCUE-RETEST.md).

**Offline scan** can start a one-time, read-only check of the ext4 system volume from a supported Linux desktop. It needs the matching [offline companion](HearthAV-Offline-amd64.deb) on a compatible systemd-boot test machine. [Check compatibility and follow the startup guide](HearthAV/OFFLINE-STARTUP.md) before preparing a scan. After startup, open **Offline scan** to see findings, gaps and the saved report. [See the encrypted Pop!_OS VM test and screenshots](HearthAV/VM-OFFLINE.md).

## What HearthAV inspects (`HearthProbe` default engine)

HearthAV enables **`HearthProbe`** by default across both the Python scanner ([scanner.py](HearthAV/scanner.py) + `HearthAV/hearthprobe*.py`) and the sandboxed zero-unsafe Rust worker ([hearth-probe](HearthAV/core/crates/hearth-probe/src/lib.rs) inside Landlock+seccomp [hearth-scan-worker](HearthAV/core/bins/hearth-scan-worker/src/main.rs)), supplementing ClamAV signatures with signature-independent deep file and runtime analysis:

| Defense Layer | What it inspects by default |
| --- | --- |
| **Containers & polyglots (Stage 0)** | Multi-offset magic carving, triple polyglots (PNG/PDF/GIF/ELF + archive/script), and bounded in-memory unpacking for ZIP/ZIP64, TAR, GZIP, BZ2, XZ, `ar`/`.deb`, `cpio`, `.pyz`, and `.jar` (100:1 decompression-ratio and depth-8 caps). |
| **Obfuscation & cryptanalysis (Stage 1)** | Gapless streaming scanning, 6-layer Base64/32/85/ASCII85/Hex/Octal/UTF-16/Unicode/ROT13/Caesar/char-array decoding, static shell/Python/JS variable folding, and single-byte, rolling/affine, and multi-byte XOR recovery. |
| **Exotic languages & capability graphs (Stage 2)** | Language-agnostic Abstract Capability Graph across Bash, Python, JS/TS/ESM, Lua, Perl, Ruby, PHP, PowerShell, Awk, Tcl, Nix, PostScript, Guile, GNU m4, build/supply-chain files (`Makefile`, `CMakeLists.txt`, `meson.build`, `build.rs`, `setup.py`, `pyproject.toml`), desktop LOTL, and AI-agent configs. |
| **Stripped binaries & bytecode (Stage 3)** | Zero-symbol ELF/eBPF parsing, x86-64/IA32/ARM64 static raw-syscall abstract slicing (including indirect registers, stack spills, and trampolines), localized 4 KiB entropy-dilution & RC4/import-starvation detection, `.rodata`/`.data` XOR recovery, and zero-execution `.pyc`/`.wasm`/`.class`/Lua bytecode parsers. |
| **Unknown threats & runtime APT defense (Stages 4–5)** | Calibrated zero-IOC statistical obfuscation scoring, priority-pinned LRU + cross-lineage artifact taint + slow-and-low APT correlation in [hearth-fusion](HearthAV/core/crates/hearth-fusion/src/lib.rs), anti-poisoning bounded online learning in [adaptive.py](HearthAV/adaptive.py), IA32 compat telemetry in [sensor.bpf.c](HearthAV/core/bpf/sensor.bpf.c), and TCP Fast Open strict egress enforcement in [net_lsm.bpf.c](HearthAV/core/bpf/net_lsm.bpf.c). |
| **Host deception & early-warning intrusion traps** | Included by default in the standard installation ([deception.py](HearthAV/deception.py), provisioned by [setup_desktop.py](HearthAV/setup_desktop.py) and [installer.py](HearthAV/installer.py), and monitored at 0% idle CPU via `select()` in [monitor.py](HearthAV/monitor.py)). Designed under Kerckhoffs’s Principle for white-box and AI APTs: zero-synthesis cold real-file dark-space traps (HMAC-selected, auto-disarming on active human opens), organic-aged non-colliding credential and mutation-only ransomware decoys (plus `hearthav decoy retire <path>` for retired real keys), per-host ephemeral local TCP/Unix canary sockets, and anti-reconnaissance meta-traps. Decisions combine an exponentially decayed Wald SPRT, Vovk conformal power martingale, exact hypergeometric/Poisson cold-file surprise, Fisher multi-pillar $\chi^2$ combination, ReAct cadence scoring, Bayesian posterior, and Tier-0 invariants. Crossing the threshold raises a critical **`deception.major`** alert (non-suppressible via MCP) advising you to **disconnect from the network, run a full scan, and run an offline scan from trusted recovery media**. |

### Measured evaluation summary (Rounds 0–5 R&D)

Evaluated on a reproducible **2,693-file (`501.32 MiB`)** suite (`129` inert synthetic evasion/APT fixtures across Waves 1–4, `40` benign lookalikes, **`2,500` real Linux OS files**, and `24` parser-DoS fuzz fixtures) — see full methodology, ablation studies, and limitations in the research reports below:

- **Production Landlock+seccomp `hearth-scan-worker` (`hearth-probe` + YARA-X):** `128/129` (`99.22%`) content-only TPR (`100%` combined with `scanner.py` filename checks), **`0/2,500` (`0.00%`) real-OS FPR** (95% Clopper-Pearson UCB `0.120%`), `0/40` lookalike FPR, `24/24` fuzz pass (`8.60 ms` max), `~58 MiB` RSS vs. ClamAV's `980 MiB` (`0/71` synthetic TPR at `4.32 MB/s`).
- **Standalone zero-unsafe Rust `hearth-probe-rs`:** `129/129` (`100%`) TPR, **`0/2,500` real-OS FPR**, **`304.9 MB/s`** (`71.4×` ClamAV), `0.20 / 2.11 ms` p50/p95 latency, `46.7 MiB` RSS, `75.0%` (`15/20`) blind zero-shot TPR (`0/6` FPR) on unseen Wave 4 payloads.
- **Automated regression suite:** `806/806` tests passing (`646` Python — including `12` deception, live-socket, and statistical-threshold tests in [test_deception.py](HearthAV/test_deception.py) — plus `160` Rust workspace), `0` warnings under `cargo clippy --workspace --all-targets -- -D warnings`, `#![forbid(unsafe_code)]` on `hearth-probe` and `hearth-fusion`.

> **Honesty & scope note:** These measurements come from inert synthetic fixtures, offline telemetry replays, and 2,500 local Linux OS files — not live wild malware or a production field pilot. See [Future Tests & Validation Roadmap](research/FUTURE_TESTS.md) for planned QEMU live-kernel, 50k-file multi-distro, air-gapped malware-zoo, `cargo-fuzz`, and field-pilot validation.

## Updates and removal

HearthAV gets new threat lists automatically. On SteamOS, open the app while online to let it check. For a new version of the app, close HearthAV, open the new installer and choose **Update or change**. Use the same option to change your settings.

To uninstall, open the installer, choose **Remove…** and then **Remove HearthAV**. Your history, quarantined files and downloaded software stay on your computer. [See exactly what stays](HearthAV/README.md#update-or-remove-the-preview).

## If you get a warning

Keep the file closed while you investigate. **Quarantine…** moves an eligible file into a private folder. It can’t stop a program that is already running. If you’re unsure, choose **Investigate** and ask someone you trust for help. Only use **Mark safe…** after checking the warning independently.

Open **Quick guide** in the app for help or read the [desktop guide](HearthAV/README.md) for restoring files, checking updates, fixing setup problems and removing HearthAV.

## Current release files

[Verify the signed checksums](HearthAV/VERIFY.md) with the [checksum list](SHA256SUMS), [signature](SHA256SUMS.sig) and [public key](HearthAV-release.pem). Obtain the key fingerprint independently.

| Download | When to use it |
| --- | --- |
| [HearthAV-Setup.run](HearthAV-Setup.run) | Recommended for desktop setup and updates. Includes Unified protection on supported x86-64 systems. |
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
