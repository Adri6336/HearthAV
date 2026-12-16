# HearthAV 2.2.1 security review

**Validation included privileged installation, guest reboots and tamper tests.** See the [2.2.1 virtual UEFI results](UEFI-VM-TESTS.md), the [2.1.1 Pop!_OS results](POP-VM-TESTS.md) and the [earlier Ubuntu tests](VM-TESTS.md). The implementer performed this review. It carries no independent certification.

The review covered the installer, Debian archive, service definitions, Python entry points, file traversal, native ClamAV worker, desktop relay, GTK decisions, MCP tools, SQLite storage and quarantine. It did not audit the source of the kernel, distribution packages, Python, GTK, systemd or ClamAV. No claim is made about catching all malware, AI-generated or otherwise.

## Privilege and data boundaries

| Component | Identity and write access | What to inspect |
| --- | --- | --- |
| Installer | Desktop account. Requests administrative access for the OS tools below. | [installer.py](installer.py), [package.py](package.py), [install.sh](install.sh), [uninstall.sh](uninstall.sh) |
| Service manager | System systemd manages the services, mount restrictions and guard directories. | [Monitor unit](system/hearthav-monitor@.service), [guard unit](system/hearthav-guard.service) |
| Boot monitor | Selected account with restricted filesystem writes, private temporary space, empty capabilities and no new privileges. Writes the account’s state. | [Monitor](monitor.py), [file scanner](scanner.py), [behavior checks](behavior.py) |
| Integrity guard | Dedicated locked hearthav-verify system account, home hidden. Writes its runtime report and private checkpoint. No user-supplied paths, file execution or repair actions. | [Guard and fixed inventory](guard.py) |
| ClamAV worker | Unprivileged subprocess. Loads official databases, then applies Landlock and receives read-only descriptors over a private socket pair. | [Native code](engine.c), [build flags](build.sh) |
| FreshClam | Existing OS updater, enabled for startup. It retains its own network and system permissions. | Distribution unit and /etc/clamav/freshclam.conf |
| Desktop relay | Desktop account. Reads guard status, heartbeat and event summaries. Saves its own cursor. | [Relay](notify.py), [user unit](system/hearthav-notify.service) |
| GUI, CLI and AI | Ordinary account. Only a person using the GUI or CLI can request file moves through HearthAV. MCP can optionally change individual approvals. | [GUI](desktop.py), [CLI](hearthav), [MCP](audit_mcp.py), [API](audit.py), [vault](vault.py) |

The system units restrict address families to Unix sockets and deny IP traffic. The boot monitor also hides selected privileged sockets. These controls apply to the supervised processes. Manual scans, GUI and MCP have the desktop account’s normal access. Local sockets, inherited group memberships and read access still matter. Review the distribution’s effective [systemd execution settings](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html). A parser bug remains a risk. [Landlock](https://docs.kernel.org/userspace-api/landlock.html) constrains new operations after setup and leaves already-open descriptors available.

## Findings and dispositions

| Risk | Finding | Implemented control and remaining exposure |
| --- | --- | --- |
| High | A user-writable v1 application would be unsafe as a privileged boot target. | Install code as root-owned files. The monitor runs as the enrolled account and verifies the package before starting. No HearthAV script, scanner or model runs under sudo. Same-account processes can still interfere with monitoring and user data. |
| High | Installing a mutable archive or executing package hooks would confer broad administrative power. | Require a caller-supplied SHA-256. Check the in-memory bytes, exact source inventory, control data, paths, metadata and links. Stage those bytes in a private root-created directory and compare the root-side digest. The release has no maintainer scripts. The installer itself and the release source must be trusted independently. |
| High | An altered or stopped monitor could lose its ability to report damage. | A separate account checks the package and service state. A separate desktop process checks for missing or stale results. Both use systemd restart policies. Root or an attacker controlling every reporting channel can defeat this scheme. |
| High | Editing local approval rows could suppress real findings. An AI might also be instructed to approve a threat by a filename. | Bind decisions to individual observations and review revisions. Verify the chain before writes, verify approval bindings on repeat suppression, and bypass matching approvals when invalid. Human and AI actors are recorded. Guard alarms are outside this API. A compromised user can rewrite local records and recompute hashes. |
| High | Mutable quarantine metadata could redirect restoration or change permissions. | Bind the item ID, destination, original mode and digest to the audited record. Check the current payload, owner, link count and permissions. Use pinned directories and no-overwrite rename. Refuse missing proofs, including v1 items. There is still a race between final identity checks and rename, and the filesystem move and database commit cannot be one atomic transaction. |
| High | The dynamic UID from 2.0.0 could not authenticate to the Ubuntu 22.04 system bus. The service checks failed even though the units were active. | Provision a locked, non-login account using the verified [sysusers file](system/hearthav.conf). Check its UID, group, shell and supplemental groups. The guard retains its restricted service environment. |
| Medium | Early boot, desktop notification failure, service overrides or stale signatures can leave gaps. | Record guard problems in the journal, retain the most recent incident, request critical notifications and retry. Monitor selected systemd properties and database age. Delivery, journal persistence and database updates depend on the OS. |
| Medium | Malicious local state, path substitutions or oversized content can cause missed coverage, crashes or resource exhaustion. | Restrict state ownership, modes and links. Disable trusted SQLite schema features. Bound package reads, archive parsing by ClamAV, queues and service memory. Report incomplete scans. Hostile same-account writers can still replace files during checks, exhaust storage, interfere with the GUI or deny service. |
| Medium | Reinstall, upgrade or removal can interrupt scanning. | Recognize the current v1 layout, preserve backups, verify installed files and effective units, then check activity. No automatic rollback to user-writable code. Inspect actual state after interruption. |

## Administrative actions

1. The wrapper launches isolated Python as the desktop account. Before requesting sudo, the package validator compiles the expected Python payload in memory, including the extensionless launcher, without executing those compiled objects. It validates the account, package, dependency versions, existing installation and recognized legacy paths. It prepares private state without sudo. The caller must verify the entire bundle and installer before launch. This release has checksums and no publisher signature.
2. The installer validates sudo credentials, then calls fixed OS programs with argument lists, an absolute working directory and a reduced environment. It checks the FreshClam unit path and overrides, enables and starts that OS updater, and waits up to ten minutes for the three required files and daily freshness. The updater stays enabled even if the package is never staged. No second downloader is launched. Presence and timestamps are preliminary checks. The ClamAV engine must also load the database successfully. The installer then creates a root-owned temporary directory in /run with mktemp, streams the verified bytes through tee, verifies with sha256sum, runs dpkg --install and removes that exact file and directory with unlink and rmdir. The [Debian archive builder](https://manpages.debian.org/bookworm/dpkg/dpkg-deb.1.en.html) sets owner and group metadata without running the build as root. The package control archive contains only control and md5sums. System package triggers, OS configuration and the local package database remain trusted.
3. The installer verifies the root-owned inventory, invokes the OS systemd-sysusers tool with the single installed /usr/lib/sysusers.d/hearthav.conf file, verifies the resulting identity and reloads systemd. The account uses /nonexistent and /usr/sbin/nologin. As described by [systemd](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html), DynamicUser reuses the preallocated identity. Its private state directory handling remains in effect. It checks effective unit paths, rejects unexpected overrides, checks FreshClam again, enables the guard and one monitor instance, and restarts the HearthAV units. The desktop session stops the recognized old user service, preserves its configuration, updates the old shortcut and starts the relay. The installer invalidates the terminal’s cached sudo timestamp on exit from the privileged stage.
4. Removal disables and stops the HearthAV system units, removes the package with dpkg and reloads systemd. It leaves FreshClam enabled and preserves the locked account, its group and state so later installs can reuse the same identity. Never grant passwordless access to the generic tools used by the installer. In particular, tee, dpkg and systemctl carry broad authority.

### What integrity checks cover

The fixed manifest in /usr/share/hearthav/integrity.json lists SHA-256 values and allowed symlinks. The guard verifies that inventory, parent ownership and write permissions, regular file modes, link counts and targets. It flags unexpected entries in the dedicated library and manifest directories. It compares the manifest with its previous same-version observation. The first observation cannot establish prior trust. The checker and manifest reside on the same machine. An administrator can change both.

The guard samples about every 15 seconds. After a roughly 30-second startup grace period it checks service activity, boot enablement, the scanner and guard fragments and overrides, the presence of all three database files and the age of the daily database file. The monitor separately checks the loaded database timestamp. Periodic sampling can miss short-lived changes. An already running scanner is left in place on an alarm. A failed package precheck prevents a new monitor start.

The system survey fingerprints selected files under /etc at roughly one-minute intervals. See WATCH in guard.py for the complete set. It compares metadata, file content or link text under limits of 4,096 entries, 1 MiB per file and 32 MiB of content per survey. Read restrictions and size limits reduce coverage. Private configuration such as sudoers may yield only metadata. The journal reports up to 64 gap names on coverage changes and up to 100 paths per delta together with totals. A change needs investigation and may be an ordinary package update. No system-wide execution blocking or complete OS file inventory is provided.

Selected module, loader, PAM, sudo, udev, systemd generator, dispatcher and FreshClam configuration changes also produce priority 2 journal entries. See `SENSITIVE` in [guard.py](guard.py). They mark changes for review without classifying the new configuration as malicious. The relay requests a critical notification once per new timestamp. The latest timestamp persists across boots. Newly covered system roots are baselined on upgrade from 2.0.x.

### Monitor liveness and rollback checks

The monitor sends [systemd notifications](https://www.freedesktop.org/software/systemd/man/latest/sd_notify.html) from its main loop about every two seconds. The unit restricts attribution to the main process. The guard reads the status via the system manager. It flags a report more than 35 seconds old at the next sample. A [75-second watchdog](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html) and a 30-second restart delay provide recovery for a stuck main loop. The worker has separate progress checks. Recovery leaves a coverage gap, including the time for signatures to load. Verify the restart count and look for repeated failures. No new root process or Linux capability is required.

The guard stores the last accepted monitor instance digest, highest reported daily database version, activity sequence and chain digest in its private state. To advance it, the monitor must report a verified chain including the previous checkpoint. A reported version of zero during startup preserves the previous version. A lower nonzero daily version triggers an alarm. The service also checks for a swapped, missing, linked or exposed history file during periodic verification. The guard sees counters and hashes through systemd and cannot directly read private history.

The installed monitor bypasses approvals on failed integrity verification. Before applying an approval, it rechecks the decision bindings and the pinned digest. The installation, monitor and guard remain components of the trust boundary. This detects some rollbacks and accidental replacements. It cannot establish the truth of new reports from a compromised main process, prove that unobserved events were recorded or protect an entire machine restored to a previous snapshot. A first install has no prior evidence. Keep independent journal copies and backups. Root, kernel and firmware compromise require investigation from a separate trusted environment.

The process check rotates through at most 18 eligible same-account processes per three-second pass, reading up to 512 KiB of mapping metadata per process. It looks for file-backed executable mappings under temporary paths and deleted mappings under the user's home. The recorded finding includes the executable and PID. No process memory is read, and mapped library paths are not retained. Legitimate software can trigger these rules. Processes inaccessible before enumeration, brief mappings, anonymous mappings and activity beyond the read limit can escape this check.

### Privileged access, kernel and firmware

Version 2.2.1 adds read-only [platform checks](PLATFORM.md) inside the existing guard account. The checks use fixed paths, bounded reads and SHA-256. The guard still has an empty capability bounding set. No privileged monitoring agent, kernel module or firmware writer is added. The most recent observations and incident survive in the guard checkpoint. Current flags and recent changes appear in the security API. Keep a separate, trusted record of important digests. The running host supplies every live measurement and can lie to the guard.

The separate [offline tool](offline.py) ships as source only. It requires a trusted recovery environment and ordinary account, treats file names as untrusted data and refuses writable volumes. It never mounts a volume or invokes target programs. A read-only filesystem can still present hostile data to the recovery kernel. Use an isolated, updated recovery environment on trusted hardware and work from protected copies when incident evidence matters. Keep the baseline and digest separate from the suspect device.

### Audit records

| Location | Contents and retention |
| --- | --- |
| System journal, identifier hearthav-installer | Best-effort JSON receipts of verification, package installation, health check or removal, and stopped operations. Correlate with sudo and dpkg logs. |
| System journal, hearthav-guard.service | Guard start, manifest inspection, coverage, configuration deltas with before and after digests, critical alarms at priority 2 and recovery. Journal retention follows host settings. |
| /var/lib/hearthav-guard/checkpoint.json | Private previous snapshot, manifest, activity checkpoint, daily version and most recent alarm. Retained across boots. A corrupt checkpoint requires investigation. |
| /run/hearthav-guard/health.json | Public, bounded summary of integrity, coverage counts and last incident. Contains package paths and status codes. A missing result or one at least 90 seconds old is unhealthy. |
| System journal, monitor instance | Changing activity-chain heads sampled roughly every ten seconds and verification failures. A short-lived action may precede the next checkpoint. |
| ~/.local/state/hearthav | Private detection history, decision history, activity chain, startup snapshots, heartbeat, relay cursor and quarantine. See [JSON and MCP guide](AUDIT.md). |

The [activity chain](ledger.py) hashes each record with its sequence and previous digest. A bounded window retains about 20,000 activities and an anchor. It checks retained evidence, documented pruning and approval and quarantine bindings. Alert deduplication can merge repeats. It captures scan scope digests and counters, without logging every clean filename. Historical rows are baselined during migration. This is a local consistency check. It cannot establish authenticity of pre-existing data, all arbitrary database edits, or a fully reconstructed or rolled-back store. Keep independent journal copies if stronger evidence is needed. Alert paths, hashes and timestamps can be sensitive.

## Review and recovery

1. On a critical notification keep suspicious files closed. Use trusted OS tools to review the service state before running an application that may have been changed. A graphical session is required for pop-ups. [Critical notification urgency](https://specifications.freedesktop.org/notification/latest/urgency-levels.html) requests prominent handling. Desktop settings or a compromised session can prevent display. The relay retries delivery failures, repeats active alarms about every 15 minutes and reports the latest unseen recovered incident after login.
2. Preserve journal records, the release digest and a private copy of relevant state. Journal access may require an administrator. Check the current boot and previous boot where retained.

~~~sh
systemctl status hearthav-guard.service "hearthav-monitor@$USER.service" clamav-freshclam.service
systemctl cat hearthav-guard.service "hearthav-monitor@$USER.service"
systemctl --user cat hearthav-notify.service
journalctl -t hearthav-installer --no-pager
journalctl -u hearthav-guard.service -p crit --no-pager
journalctl -u hearthav-guard.service -n 200 --no-pager
journalctl -u "hearthav-monitor@$USER.service" -n 100 --no-pager
journalctl --user -u hearthav-notify.service -n 80 --no-pager
dpkg-query -W hearthav
dpkg --verify hearthav
~~~

3. Compare the package inventory and manifest against independently trusted release bytes. The distribution’s dpkg verification is a secondary check. If an attacker may have administrator access, use a trusted recovery environment and seek incident-response assistance. A local green report cannot clear that suspicion.
4. For an interrupted install, establish which services are running and which package version is configured. Keep old files and quarantine intact. Resolve conflicting paths, broken dependencies or unexpected overrides before retrying the same verified release. Review any leftover private staging directory with an administrator. Preserve a damaged checkpoint for investigation. Do not silence an alarm by replacing the baseline with unverified current files.
5. After restoring trust, check the monitor heartbeat, guard, activity chain and signature freshness. Investigate missing coverage. If a move was interrupted, compare the original and quarantine locations against known hashes before taking any recovery action. Review pre-2.0 quarantines separately because their metadata is unauthenticated.

If history disagrees with the guard, preserve both stores and the journal. Compare the last `activity_anchored` event with a trusted, independent backup. A stale backup or more than a retention window of activity between checkpoints may fail verification. Restore only a verified history that includes the retained checkpoint, with writers stopped. Restart the service and confirm the activity and guard checks pass. If continuity cannot be established, treat the gap as unresolved. Do not reset the guard to make an alarm disappear.

## Validation record and remaining acceptance tests

The Pop!_OS suite passed 91 tests across tests.py, test_audit.py, test_decisions.py, test_security.py, test_resilience.py and test_platform.py. The [lab report](UEFI-VM-TESTS.md) distinguishes installed tests from simulations. Cases include package inventory, owner and mode mismatch, substituted paths, digest failure before dpkg, simulated service failures, offline alarm recovery, notification retries, changed evidence, forged approvals, vault metadata edits, retention and real ClamAV scanning. The extracted package passed clean text, EICAR and compressed EICAR checks. In earlier validation the unchanged native helper rebuilt byte-for-byte and passed a GCC static analysis pass. Two package builds matched. systemd-analyze verified the unit files against fixture units. The desktop file validated and an offscreen GTK test exercised the critical banner, recovery, confirmation and safe-list controls. The separate [VM run](VM-TESTS.md) exercised the installer, sudo authentication, real systemd services, a virtual desktop notification daemon and reboots.

### Disposable VM acceptance plan

- Snapshot a matching disposable system. Test a fresh installation and a separate migration from a v1 fixture with known approvals and quarantine. Compare private data, backups and package ownership. Confirm that systemd starts the monitor as the intended account, the guard as the dedicated locked service user and the relay in the graphical session.
- Inspect effective directives and any sandbox failures. Confirm access to monitored folders and signatures, private state writes, journal records, no stale heartbeat and successful engine startup. Test ordinary and login-unlocked homes separately.
- Reboot without logging in. Verify boot records and update service state. Test a benign fixture integrity mismatch in the disposable snapshot. Confirm a critical journal entry, subsequent desktop warning, recovery and prior-incident retention. Confirm that the AI decision tools cannot suppress the integrity alarm.
- Verify the actual desktop handles critical urgency, failed delivery and reminders. Test a stopped service, an unavailable signature database, an unreadable directory and storage exhaustion. Review the recorded coverage gaps.
- Simulate an interrupted migration. Test reinstallation, removal and reboot. Verify preserved history and quarantine, no duplicate monitors, no obsolete enabled links and no unintended updater changes. Restore the VM snapshot after the trial.
