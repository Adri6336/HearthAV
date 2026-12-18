# HearthAV 4.1 · Linux desktop guide

**Desktop source version `4.1.0~rc2~dev6.0`.** Use the [isolated build instructions](#rebuild-from-source) and [unified test report](UNIFIED.md) to evaluate this unsigned candidate in a disposable guest. The [installation instructions](#installation-and-rebuild) use the signed 4.0.0 archive. Keep its installer, source and package together.

## Novel defense core

The [managed evaluation](MANAGED.md) ties enrollment to a verified release and checks every enrolled account before ordinary startup. It has a separate administrator workflow. The legacy single-account installer cannot activate or replace it. Read the guides to [file intake](INTAKE.md) and [local site checks](WEB.md) before testing those options.

The [unified core](UNIFIED.md) adds a **Network** page with administrator-approved changes. File scans still work without the core. Open **Activity** to review a warning. The desktop keeps full background signature scanning by default. The older setup below remains available for compatibility tests.

The optional [core package](CORE.md) has its own version, `0.1.0~rc1`. In a disposable guest, start with the [sensor](sensor/README.md). The rebuilt managed desktop displays advisories and denial counts in **Activity** and **Advanced**. Use [audit and MCP](AUDIT.md#protection-status) to investigate them. The [file policy](lsm/README.md) needs separate administrator configuration. Review grants first to avoid blocking browsers, editors or SSH. The [offline launcher](sandbox/README.md) runs only jobs you select.

The desktop installer leaves the core and its services alone. Once the guard records a core installation, follow the [digest approval procedure](CORE.md#approving-a-core-upgrade-or-removal) before changing or removing it. See [earlier execution gates](CORE.md#earlier-deployments) for compatibility and fallback testing.

## Desktop installation overview

**Start with alerts only.** The [settings and response guide](PROTECTION.md) describes all 14 options, the local learning profiles and how to reverse a quarantine. [Review the evidence and limitations](VM-4.md) and the [security review](SECURITY.md). A finding needs investigation. A quiet dashboard cannot establish that a system is clean.

For a managed Pop!_OS desktop use the [signed release verification steps](VERIFY.md) before the [installation section](#installation-and-rebuild). For other distro families or a foreground monitor use the [portable build](PORTABLE.md). The desktop installation changes system files and boot settings. The [research notes](THREAT-REVIEW.md) explain why some alerts focus on developer tools and package changes.

Use **Investigate → Save .txt…** to prepare a [redacted AI handoff](AUDIT.md). For rapid threats, review the [optional kernel execution policy](SHIELD.md) and [offline document copies](PRESERVATION.md). The separate [LUKS recovery scanner](RECOVERY.md) checks a selected filesystem from an independently trusted recovery OS.

**For offline verification only**, use the [recovery guide](PLATFORM.md#offline-verification-from-a-trusted-recovery-environment). The optional `--protected` mode works from separate trusted media without installing the desktop package. The [offline VM report](OFFLINE-VM-TESTS.md) covers all six previously unreadable files.

After [installation](#installation-and-rebuild), systemd starts a monitor for one configured account at boot. A separate integrity service monitors the installed files. Look for **HearthAV** in Applications, or run `hearthav gui`. The boot monitor continues when you close the window. Closing the window during a manual scan cancels that manual scan.

**Actions are opt-in.** The installed desktop responder can move confirmed downloads to the vault or pause up to 16 matching native processes together for about five seconds. It never requests termination of a detected program. Review unexpected activity promptly. Never open an unfamiliar file to inspect an alert. A clean result means no enabled rule matched the data examined. Malware can still be missed.

## Audit detections with an AI

Start with `/usr/bin/hearthav audit security` for guard, monitor and audit integrity. Run `hearthav audit` for a JSON summary or `hearthav audit list` for individual events. The [audit API guide](AUDIT.md) explains how to connect an MCP client, review related detections and track new events. Paths and original messages are hidden by default. The default MCP server is read-only. A trusted AI client can also manage individual safe decisions with the [optional decision tools](AUDIT.md#enable-safe-decisions). Installation connects no external service.

## Keep definitions up to date

[FreshClam](https://docs.clamav.net/manual/Usage/SignatureManagement.html) downloads the official ClamAV databases. The installer enables the updater for system startup and waits up to ten minutes for nonempty main, daily and bytecode files and a recent daily file before staging the package. The engine then checks that it can load official signatures. If the download takes longer, FreshClam stays enabled. Check its journal before retrying. Check it with the following commands.

~~~sh
systemctl is-enabled clamav-freshclam.service
systemctl is-active clamav-freshclam.service
~~~

Expect `enabled` and `active`. HearthAV checks for database changes every five minutes between files, reloads the engine and schedules new scans. It warns after 72 hours without fresh definitions. The guard flags any of the three required files going missing or a lower loaded daily database version. Keep Pop!_OS and ClamAV updated through your regular system updates. A library or kernel upgrade can require a restart.

## What gets checked

| Location or signal | Coverage |
| --- | --- |
| Installed files | The guard checks ownership, permissions, approved links, installation inventory and SHA-256 at startup and about every 15 seconds. The monitor requires a successful package check before starting. |
| Scanner and audit | The guard checks the main process heartbeat and retains the last verified activity sequence and digest under a separate account. A stalled monitor can trigger automatic restart. |
| Privileged access and boot | The guard compares two module listings, checks privileged accounts, kernel settings, taint indicators and selected firmware data. It monitors selected boot files, binaries and configuration. Review `guard.platform` in `hearthav audit security` even if the service is healthy. See [interpretation and offline verification](PLATFORM.md). |
| System configuration | About once a minute the guard fingerprints selected readable startup, module, device, network dispatcher, package manager, ClamAV, PAM, SSH, sudo, polkit and service configuration. Sensitive changes request a critical alert. Changes may be legitimate. Inspect the system journal for details and coverage gaps. |
| Downloads, Desktop, ~/.local/bin | Existing regular files and new or changed files in subfolders. New files go ahead of background checks. |
| User and system startup entries | Checks selected shell profiles, authorized_keys, user autostart, user systemd units and generators, GNOME extensions, D-Bus services, X sessions, environment settings, systemd configuration, cron locations and /etc/ld.so.preload every 15 seconds. The first snapshot is a baseline, which cannot establish prior integrity. Regular startup files are scanned. Symlink targets are recorded as text. |
| Documents and Pictures | A burst of changes to 30 distinct files with recognized document or media extensions in 10 seconds raises a review alert. These folders receive no routine content scan. Downloads and Desktop also receive burst checks. |
| Running processes | At the default plugged-in interval of three seconds, the monitor samples visible processes belonging to your user. It reviews executable paths and selected interpreter arguments. It also samples file-backed executable mappings for temporary paths or deleted files in your home directory. The mapping check reads metadata only. Short-lived activity can escape sampling. |
| Browser code | Selected browser extension files and native messaging registrations. See [what this covers](INSPECTION.md#browser-files). |
| Execution attempts | Only an administrator-enabled [barrier](SHIELD.md) blocks direct launches in marked Downloads directories. The updated listener attempts to mark new subdirectories. Check for gaps before relying on it. |
| Any other local file or folder | Choose **Scan file** or **Scan folder**. Only scan folders you trust HearthAV to read. |

HearthAV uses the configured XDG desktop folder paths when available. A folder mapped to the entire home directory or filesystem root is omitted. Existing content is checked on service startup, on a database reload, and after 24 hours of continuous operation. At the default plugged-in setting, a walk every 15 minutes reconciles changed files and directory watches. If a monitored root was missing at startup, it can take that long to be discovered after creation.

The scanner uses [libclamav](https://docs.clamav.net/manual/Development/libclamav.html) with official databases, archive and document parsing, phishing and heuristic indicators. The [static checks](INSPECTION.md) examine filenames and up to 4 MiB of scripts or 8 MiB of recognized binaries. Larger inputs receive sampled inspection. The scanner looks for combinations such as hidden executable content, decoding with dynamic execution, credential-store references with outbound transfer, or recursive encryption with deletion. A separate early check can flag new files while the engine is busy. Rules are indicators and may flag legitimate installers or developer tools. The approach applies regardless of who wrote the code. There is no reliable AI-authorship classification or measured detection rate against novel malware here.

## Review an alert

Open **Activity**. Controls on this page let you review, quarantine, mark safe or restore an item. Automatic actions have narrower eligibility than manual actions.

1. **Match** means ClamAV found a signature. Keep the file closed. Select the alert to see its path and, when available, SHA-256. A **Review** indicates a heuristic or behavior pattern. A **Change** indicates a startup or login change. Check whether an installation, update or other action explains it.
2. **Quarantine** moves a selected file into a private folder and removes its execute bits, after confirmation and a fresh SHA-256 comparison. It accepts ordinary files up to 256 MiB owned by your user within your home folder, with one hard link and on the same filesystem. The original remains if the hash differs. Quarantine cannot undo prior execution and is not a sandbox. Your account still has access to the file.
3. **Restore** checks the recorded destination, permissions and content hash and moves a file back with its original permissions. Restore only a file you trust. If another file occupies the original path, restore stops. A restored file may trigger another alert. Pre-2.0 quarantine items lack a verifiable destination record and stay isolated for manual review.
4. **Include scan limits** shows oversized files, reported encrypted content and reported engine limits. **Error** means a check failed. A limit or error provides no clean verdict. Obtain an unencrypted copy from a trusted source or verify the publisher's signature before using an uninspected file.
5. If you suspect a program is already compromising the PC, disconnect it from the network, avoid entering credentials and seek incident-response help. Keep independent, tested backups.

## Mark a detection safe

1. In **Recent activity**, select a detection. Review the path, reason, fingerprint if present and stated scope. A signature hit deserves independent verification.
2. Choose **Mark safe** and confirm. Future scans still run. Exact repeats stop generating notifications, active results and scan exit-code warnings. The original evidence remains in **Safe list**. Manual scans can still report different findings or incomplete coverage.
3. Select **Safe list** to see saved decisions, the source of each decision and repeat counts. Select an entry and choose **Undo safe** to return it to activity. Use **Scan file** for an immediate recheck. Session totals can include earlier hits. A saved decision never moves a file or restores one from quarantine.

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
~~~

If your terminal cannot find the command, use `/usr/bin/hearthav` instead. Manual scans return 0 for no unsilenced flags, 1 for a match or review, and 2 for a failure, no files, or incomplete coverage. Code 2 takes precedence when results are mixed. Manual scans load a separate engine and can temporarily use another gigabyte or more of RAM. The main window shows monitor counters separately from manual results. History combines both. Self-test uses only harmless EICAR test data and a clean control. It verifies basic plumbing, with no claim about novel threats.

## Privacy, resources and limits

- File contents stay local. The monitor opens no network listener and sends no cloud submissions. FreshClam has its own network access for updates. After ten seconds of login grace, the desktop relay wakes on monitor status replacements, normally every two seconds and earlier for new response requests. It combines rapid updates and checks at least every ten seconds while idle. Slow checks or notifications can add delay. Scan limits are available in history.
- Session state lives in ~/.local/state/hearthav with owner-only directory permissions. It includes startup fingerprints, status, alert paths, timestamps, reasons and hashes where relevant. The process monitor stores a fingerprint for eligible observations, without recording raw arguments. Ordinary history is pruned periodically to approximately 5,000 recent entries and 90 days. Active safe decisions keep their source events. The local decision log records changes even after undo. Quarantined files persist separately.
- The monitor runs as your user with a systemd CPU quota of one core and a 3 GiB memory limit. The [Landlock](https://docs.kernel.org/userspace-api/landlock.html) worker restricts new file opens to its private temporary directory after loading signatures. The supervisor supplies read-only descriptors. Scanned files are never executed by HearthAV.
- Files over 256 MiB get only a sample check. ClamAV has a 768 MiB expanded-data budget, 25 levels of nesting, 20,000 archive entries and a 60-second engine budget per file. Some formats, internal errors or parser limits can prevent full inspection without an explicit warning. Symbolic links and special files are skipped. Inaccessible folders and dropped events can reduce coverage.
- [Linux inotify](https://man7.org/linux/man-pages/man7/inotify.7.html) observes filesystem events after they occur. A file may execute before an alert. The scanner runs with the configured user’s permissions. Other users, privileged processes, kernel threats, memory-only malware, and files outside the listed scope can go undetected. A same-account process can interfere with the scanner, user history, notification settings or user-owned shortcuts. The system files and independent guard use separate ownership.
- A long first pass is expected for large downloads and archives. **Pending** includes files in progress. Session totals count checks, including repeat checks. A burst of bulk edits, a software update or a restore can legitimately raise an alert.

## Respond to a protection alert

If a critical alert appears, inspect the guard journal first. The app itself could have changed. Critical desktop notifications request no expiry and repeat about every 15 minutes while an issue persists. The desktop controls how notifications appear. The independent guard keeps the latest incident across reboots, including when it recovers while you are logged out. Verify any unexpected change from a trusted copy. See [review and recovery](SECURITY.md#review-and-recovery).

~~~sh
journalctl -u hearthav-guard.service -n 100 --no-pager
journalctl -u "hearthav-monitor@$USER.service" -n 60 --no-pager
systemctl status hearthav-guard.service "hearthav-monitor@$USER.service"
systemctl --user status hearthav-notify.service
/usr/bin/hearthav audit security
/usr/bin/hearthav audit activity --limit 20
~~~

## Installation and rebuild

The following installation and removal steps apply to **signed 4.0.0**. Work in a fresh directory extracted from the [verified archive](VERIFY.md). The source checkout expects a different package version.

Target environment is a single desktop account on amd64 Pop!_OS 22.04 with systemd 249+, a graphical systemd session, Python 3.10+, SQLite 3.35+, GTK 3, ClamAV 1.5.x with libclamav.so.12 and Linux Landlock ABI 3+. The account needs a conventional home under /home and a username of up to 31 lowercase letters, digits, underscores or hyphens, starting with a letter or underscore. The installer checks package versions and existing paths. Home and state directories must be owner-controlled with no group or other write permission. Login-unlocked homes may delay scanning.

These are the runtime packages on a compatible APT system. The installer does not fetch them. A fresh system needs the main, daily and bytecode databases before scans can succeed.

~~~sh
sudo apt install clamav clamav-freshclam libclamav12 python3 python3-gi gir1.2-gtk-3.0 libnotify-bin
~~~

### Before installation

For configurations beyond the tested VM, trial installation on a disposable clone first. Obtain a trusted copy of the entire release, verify its provenance and compare the archive and package hashes to the release checksums through a trusted channel. A checksum included alongside a download cannot authenticate the publisher. From the extracted HearthAV directory inspect the package and run the unprivileged checks.

~~~sh
sha256sum hearthav_4.0.0_amd64.deb
dpkg-deb --info hearthav_4.0.0_amd64.deb
dpkg-deb --contents hearthav_4.0.0_amd64.deb
./tests.py
./test_audit.py
./test_decisions.py
./test_security.py
./test_resilience.py
./test_platform.py
./test_offline_reader.py
./test_hardening.py
./test_adaptive.py
./test_response.py
for suite in test_inspection.py test_investigation.py test_observers.py test_preservation.py test_recovery.py
do
  /usr/bin/python3 -IB "$suite" || exit 1
done
./hearthav self-test
~~~

### When ready to deploy

Close any old HearthAV windows and pause client connections. Preserve a private backup of your history and quarantine before migrating. Run the wrapper as your ordinary desktop user inside a graphical session. Replace the placeholder with the verified SHA-256 of the Debian package. The wrapper refuses root invocation and requests sudo internally. Installing the Debian file alone skips the migration and boot setup.

~~~sh
./install.sh --sha256 VERIFIED_PACKAGE_SHA256
/usr/bin/hearthav status
/usr/bin/hearthav audit security
~~~

The installer provisions locked accounts named hearthav-verify and hearthav-shield. The optional shield stays off until administrator activation. It can upgrade configured 2.0.0, 2.0.1, 2.1.0, 2.1.1, 2.2.0, 2.2.1 and 3.0.0 packages. An earlier incident may remain visible after recovery. Check the current guard result and journal. The status command reports pending checks and returns 2 during the initial service check window, typically 30 seconds.

A recognized v1 user service is disabled and stopped. The old service and desktop files get a .v1-disabled suffix. The existing command link is redirected to the root-owned launcher. The old application directory remains dormant. Update clients to use /usr/bin/hearthav directly. Unrecognized or conflicting files stop migration. The installer checks service status and waits up to three additional minutes for a healthy monitor. Check the journal and coverage after the first reboot. A failed install can leave a partial state.

### Removal

Disable and stop the [optional shield](SHIELD.md) first if enabled. Run ./uninstall.sh as the same desktop account from a trusted release. It stops the relay and boot services, removes the system package and cleans up the migrated shortcut. It keeps user history, quarantine, legacy backups, the locked service accounts and groups, guard state and the system's FreshClam updater. It does not automatically reactivate the earlier monitor.

### Rebuild from source

For the current desktop candidate, start in the checkout's `HearthAV/` directory as an ordinary user with the runtime dependencies and current ClamAV databases. The first check builds in a temporary directory. Use a private copy for the manual build so the tracked 4.0.0 native helpers stay intact.

~~~sh
sudo apt install build-essential libclamav-dev libssl-dev dpkg-dev
/usr/bin/python3 -IB check-source.py --core
work=$(mktemp -d)
mkdir "$work/HearthAV"
tar --exclude=./core/target -cf - . | tar -xf - -C "$work/HearthAV"
cd "$work/HearthAV" || exit 1
./build.sh
./build-shield.sh
python3 -I -B package.py
./hearthav --version
dpkg-deb --info hearthav_4.1.0~rc2~dev6.0_amd64.deb
./test_security.py
~~~

The candidate installer recognizes managed 4.0.0 installations. A full desktop upgrade and reboot still need validation. Use a disposable guest, preserve private state and review [settings migration](PROTECTION.md#if-hearthav-cannot-verify-settings) first. Build the [core](CORE.md#build-and-verify-without-installing) separately.

The package builder uses a fixed timestamp for repeatable archives. Compiler and distribution differences can change package hashes. Verify rebuilt artifacts independently. This project is distributed under GPL version 2. The source and license are in this folder. ClamAV comes from the operating system.
