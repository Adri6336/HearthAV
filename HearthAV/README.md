# HearthAV • Linux desktop guide

After [installation](#reinstall-or-rebuild), HearthAV runs for the current desktop user. Look for **HearthAV** in Applications, or run `hearthav gui`. The session monitor continues when you close the window. Closing the window during a manual scan cancels that manual scan.

**The monitor raises alerts. It does not block execution, kill processes, or move files automatically.** Review unexpected activity promptly. Never open an unfamiliar file to inspect an alert. A clean result means no enabled rule matched the data examined. Malware can still be missed.

## Audit detections with an AI

Run `hearthav audit` for a JSON summary or `hearthav audit list` for individual events. The [audit API guide](AUDIT.md) explains how to connect an MCP client, review related detections and track new events. Paths and original messages are hidden by default. The default MCP server is read-only. A trusted AI client can also manage individual safe decisions with the [optional decision tools](AUDIT.md#enable-safe-decisions). Installation connects no external service.

## Keep definitions up to date

[FreshClam](https://docs.clamav.net/manual/Usage/SignatureManagement.html) downloads the official ClamAV databases. Check that the service is running and enabled at boot.

~~~sh
sudo systemctl enable --now clamav-freshclam.service
systemctl is-enabled clamav-freshclam.service
systemctl is-active clamav-freshclam.service
~~~

Expect `enabled` and `active`. HearthAV checks for database changes every five minutes between files, reloads the engine and schedules new scans. It warns after 72 hours without fresh definitions. Keep Pop!_OS and ClamAV updated through your regular system updates. A library or kernel upgrade can require a restart.

## What gets checked

| Location or signal | Coverage |
| --- | --- |
| Downloads, Desktop, ~/.local/bin | Existing regular files and new or changed files in subfolders. New files go ahead of background checks. |
| User and system startup entries | Checks selected shell profiles, authorized_keys, user autostart, user systemd units, environment settings, systemd configuration, cron locations and /etc/ld.so.preload every 15 seconds. The first snapshot is a baseline, which cannot establish prior integrity. Regular startup files are scanned. Symlink targets are recorded as text. |
| Documents and Pictures | A burst of changes to 30 distinct files with recognized document or media extensions in 10 seconds raises a review alert. These folders receive no routine content scan. Downloads and Desktop also receive burst checks. |
| Running processes | Every three seconds the monitor samples visible processes belonging to your user. It reviews executable paths and selected interpreter arguments. Short-lived activity can escape sampling. |
| Any other local file or folder | Choose **Scan file** or **Scan folder**. Only scan folders you trust HearthAV to read. |

HearthAV uses the configured XDG desktop folder paths when available. A folder mapped to the entire home directory or filesystem root is omitted. Existing content is checked at login, on a database reload, and after 24 hours of continuous operation. A walk every 15 minutes reconciles changed files and directory watches. If a monitored root was missing at startup, it can take that long to be discovered after creation.

The scanner uses [libclamav](https://docs.clamav.net/manual/Development/libclamav.html) with official databases, archive and document parsing, phishing and heuristic indicators. Custom checks examine filenames and the first 512 KiB for combinations such as hidden executable content, decoding with dynamic execution, credential-store references with outbound transfer, or recursive encryption with deletion. A separate early check can flag new files while the engine is busy. Rules are indicators and may flag legitimate installers or developer tools. The approach applies regardless of who wrote the code. There is no reliable AI-authorship classification or measured detection rate against novel malware here.

## Review an alert

1. **Match** means ClamAV found a signature. Keep the file closed. Select the alert to see its path and, when available, SHA-256. A **Review** indicates a heuristic or behavior pattern. A **Change** indicates a startup or login change. Check whether an installation, update or other action explains it.
2. **Quarantine** moves a selected file into a private folder and removes its execute bits, after confirmation and a fresh SHA-256 comparison. It accepts ordinary files up to 256 MiB owned by your user within your home folder, with one hard link and on the same filesystem. The original remains if the hash differs. Quarantine cannot undo prior execution and is not a sandbox. Your account still has access to the file.
3. **Restore** verifies the stored hash and moves a file back with its original permissions. Restore only a file you trust. If another file occupies the original path, restore stops. A restored file may trigger another alert.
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
| Event only | Only the selected observation leaves activity. This applies to bulk changes and records without a reliable fingerprint, including older process alerts. Future occurrences can alert again. |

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

If your terminal cannot find the command, use `~/.local/bin/hearthav` instead. Manual scans return 0 for no unsilenced flags, 1 for a match or review, and 2 for a failure, no files, or incomplete coverage. Code 2 takes precedence when results are mixed. Manual scans load a separate engine and can temporarily use another gigabyte or more of RAM. The main window shows monitor counters separately from manual results. History combines both. Self-test uses only harmless EICAR test data and a clean control. It verifies basic plumbing, with no claim about novel threats.

## Privacy, resources and limits

- File contents stay local. The monitor opens no network listener and sends no cloud submissions. FreshClam has its own network access for updates. Generic notifications are rate-limited by category. Scan limits are available in history.
- Session state lives in ~/.local/state/hearthav with owner-only directory permissions. It includes startup fingerprints, status, alert paths, timestamps, reasons and hashes where relevant. The process monitor stores a fingerprint for eligible observations, without recording raw arguments. Ordinary history is pruned periodically to approximately 5,000 recent entries and 90 days. Active safe decisions keep their source events. The local decision log records changes even after undo. Quarantined files persist separately.
- The monitor runs as your user with a systemd CPU quota of one core and a 3 GiB memory limit. The [Landlock](https://docs.kernel.org/userspace-api/landlock.html) worker restricts new file opens to its private temporary directory after loading signatures. The supervisor supplies read-only descriptors. Scanned files are never executed by HearthAV.
- Files over 256 MiB get only a sample check. ClamAV has a 768 MiB expanded-data budget, 25 levels of nesting, 20,000 archive entries and a 60-second engine budget per file. Some formats, internal errors or parser limits can prevent full inspection without an explicit warning. Symbolic links and special files are skipped. Inaccessible folders and dropped events can reduce coverage.
- [Linux inotify](https://man7.org/linux/man-pages/man7/inotify.7.html) observes filesystem events after they occur. A file may execute before an alert. This is user-session monitoring. Other users, privileged processes, kernel threats, memory-only malware, and files outside the listed scope can go undetected. Malicious code with your permissions could tamper with this monitor or its history.
- A long first pass is expected for large downloads and archives. **Pending** includes files in progress. Session totals count checks, including repeat checks. A burst of bulk edits, a software update or a restore can legitimately raise an alert.

## Service controls

~~~sh
systemctl --user status hearthav.service
journalctl --user -u hearthav.service -n 40 --no-pager
systemctl --user restart hearthav.service
~~~

To stop automatic monitoring and leave the app installed, run `systemctl --user disable --now hearthav.service`. To resume, run `systemctl --user enable --now hearthav.service`. To uninstall, restore any trusted quarantined files you need first, then run `./uninstall.sh` from this folder as your desktop user. It keeps history, quarantined files and the separate system ClamAV packages.

## Reinstall or rebuild

This build targets the tested x86-64 Pop!_OS 22.04 configuration with systemd user sessions, Python 3.10+, GTK 3, ClamAV 1.5.x with libclamav.so.12, and Linux Landlock ABI 3 or newer. On a compatible system, install the runtime packages below.

~~~sh
sudo apt update
sudo apt install clamav clamav-freshclam python3 python3-gi gir1.2-gtk-3.0 libnotify-bin
sudo systemctl enable --now clamav-freshclam.service
~~~

Allow FreshClam to obtain main, daily and bytecode databases. Check that `clamscan --version` shows the engine and database version. The included worker is built from engine.c. Only rebuilding it needs the development packages below.

~~~sh
sudo apt install build-essential libclamav-dev libssl-dev
./build.sh
~~~

From this folder run these as the ordinary desktop user. Installation runs the engine self-test before copying the service and launcher.

~~~sh
./tests.py
./test_audit.py
./test_decisions.py
./install.sh
~/.local/bin/hearthav status
~~~

The program is distributed under GPL version 2. The source and license are in this folder. ClamAV is provided by the operating system. Restore or update from a trusted copy of these files.
