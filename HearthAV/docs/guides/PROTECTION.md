# Choosing protection in HearthAV

The [guided installer](../../README.md) recommends unified monitoring and starts file checks at sign-in on supported PCs. Reopen setup to change either option. With sign-in checks off, **Start watching** runs checks until you stop them or close the window. SteamOS has manual scans only. The guided installer offers automatic actions for the live file monitor. The boot scanner and managed policies require a separate system installation.

Use **Overview** to start a scan. **Activity** shows the last 250 findings in the current view. Choose a row for evidence, safe decisions or quarantine. Open **Protection** to control what the installed monitor observes and how it responds. **Advanced** shows coverage, profile status and performance controls. Save changes on either settings page. A running monitor rereads preferences about every ten seconds. A previously scheduled sweep may still finish on the old schedule.

Open **Advanced → Technical details and coverage** for a breakdown of the latest report. Each card identifies what the monitor could confirm.

![Example coverage cards for the threat list, integrity, folders, kernel, traps, learning, apps and network](../images/HearthAV-Coverage.png)

The [in-home Downloads execution barrier](../archive/legacy-core/SHIELD.md) and the [dedicated noexec volume](../archive/legacy-core/MOUNT-POLICY.md) are separate administrator options. Neither depends on these preferences or per-file approvals.

## Bash inspector

Guided setup preselects **Bash inspector** on supported x86-64 systems with background checks. It reads newly copied text locally and looks for shell commands. Setup remembers saved choices on upgrade. Clear the switch during setup or turn it off in **Protection** and choose **Save settings** to disconnect the listener and dismiss any pending review.

The drawer spans the available height of the display, or the HearthAV window for an in-app review. Scroll **What it would do** to see long explanations. The verdict and buttons stay in place. Expand **Show exact command (safe view)** for a read-only preview. Underlined tokens expose line breaks, hidden controls and non-ASCII characters. Long commands are split into pages.

![The Bash inspector keeps the verdict and buttons visible while a long list of steps scrolls](../images/HearthAV-Bash-scroll.png)

- **Discard** or **Discard command** dismisses the review. Pressing **Escape** in the drawer or closing it also dismisses without copying, including while the spinner runs.
- **Copy command** requests the original text, including hidden characters. **Copy anyway** appears for risky or incomplete reviews. A dangerous or critical verdict requires an explicit confirmation before copying.
- **Skip check & copy** stops an unfinished review and requests the original text. If clearing failed, it may already be on the clipboard. Check for **Copy unconfirmed** before pasting. A newer selection takes precedence.

- The installed listener runs as your desktop user, starts at sign-in and works with the main window closed. Guided desktop installations use a per-user autostart entry and the Debian package ships a graphical-session user service. Portable and source builds watch while the app is open.
- On X11 and Wayland desktops offering `ext-data-control-v1` or `wlr-data-control`, copy a command in another app to trigger the drawer. Wayland monitoring skips the clipboard contents present when it starts. Where available, GTK Layer Shell places the drawer at the screen edge. Other compositors can choose its position.
- On GNOME Wayland, guided setup installs and requests activation of the **HearthAV Bash inspector** extension when you select the inspector. **Sign out and back in** to load a new or changed extension. Check **Protection** for background clipboard access. If GNOME blocks activation, review the switch in GNOME Extensions. The extension requires GNOME Shell 42 or later and waits for the helper to verify the saved preference before listening.
- Setup refreshes an existing HearthAV GNOME extension to version 4 even when the inspector is off, and removes it when you uninstall via setup (`--remove`). It selects the files for the installed GNOME version and leaves newer, system-managed and unrecognized copies alone. On a desktop without an active connection, **Protection** offers **Install GNOME extension** or **Update GNOME extension**.
- If the desktop offers neither integration or the GNOME extension is inactive, bring HearthAV to the foreground after copying, or press **Ctrl+K** there for a manual review. Protection shows when this fallback applies.
- The listener checks the regular clipboard for text up to 256 KiB. It skips recognized private clipboard formats and leaves the middle-click selection and clipboard history alone. Command recognition can miss unusual syntax or mistake ordinary text for a command. Wait for the drawer before pasting. A clipboard change notification cannot block an immediate paste.
- HearthShell analyzes the text in memory in a confined local worker on x86-64 Linux. It does not run the command, fetch remote content, upload the clipboard or put command text in Activity. The optional unified scanner checks embedded content. A low-risk verdict cannot account for every alias, file, branch or remote payload.

## Defaults and controls

For new native installations with background checks, guided setup recommends the full-speed profile below. Enhanced monitoring increases power use and can produce more alerts. The inspector requires the x86-64 analysis tools. Automatic download actions require an eligible Downloads folder. HearthImmune has separate controls. Review the displayed location and clear any choices you don’t want. Saved preferences carry forward across updates. In the guided app, **Use defaults** previews these recommendations before you save.

The fallback column applies to the separate system package, unconfigured monitors and a command-line settings reset. A missing or unverifiable profile never authorizes clipboard review, automatic quarantine or process pauses.

**Save settings** and **Discard** apply to both Protection and Advanced. The bar shows where each pending change was made. Turning off **Watch running apps** disables the checks that need it. [Appearance and sound](APPEARANCE.md) choices save separately and take effect immediately.

![Four pending changes across both settings pages after disabling app monitoring and deep review](../images/HearthAV-Settings.png)

| CLI name | Guided | Fallback | Choices and implications |
| --- | --- | --- | --- |
| `learn` | true | true | Update local profiles during monitoring. Turning it off suspends training and novelty reviews. It retains the saved profile. |
| `watch_processes` | true | true | Inspect visible processes belonging to your account. Turning it off disables process observations. |
| `inspect_maps` | true | true | Include bounded executable mapping, I/O and socket-count observations for eligible processes. |
| `browser_watch` | true | true | Observe selected extension files, manifests and native messaging registrations. See [browser scope](INSPECTION.md#browser-files). |
| `bash_inspector` | true | false | Review recognized shell commands copied in the graphical session. |
| `developer_watch` | true | true | Check selected user Python startup files, Cursor and VS Code MCP settings, Claude settings and ~/.mcp.json. |
| `deep_review` | true | true | For selected file outliers inspect another 512 KiB at the midpoint or tail. A process outlier can request a scan of its on-disk executable under your home directory. |
| `auto_quarantine` | true | false | Move eligible, twice-confirmed downloads to the private vault. |
| `pause_process` | true | false | Pause up to 16 eligible processes running the same native download for about five seconds. Requires process monitoring. |
| `immune_heal` | true when available | false | [Behavioral containment and recovery](#behavioral-containment-and-recovery) requires process monitoring and the native helper. Apps can stay paused until released. Stronger evidence can lead to termination and document recovery. |
| `energy` | performance | adaptive | adaptive, performance or economy. Automatic uses the power supply's reported discharging state. |
| `sensitivity` | sensitive | balanced | cautious, balanced or sensitive. Only the model threshold changes. |
| `sweep_minutes` | 5 | 15 | 5, 15, 30 or 60 between reconciliation walks. |
| `process_seconds` | 2 | 3 | 2, 3, 5 or 10 between scheduled process samples. The quicker check below runs independently. Short-lived activity can be missed. |
| `batch_size` | 600 | 300 | 50, 150, 300 or 600 directory entries per walk batch. |
| `burst_count` | 15 | 30 | 15, 30, 60 or 120 distinct documents changed within ten seconds for a bulk-change warning. |

Use `hearthav settings` to view the stored choices. For example, `hearthav settings energy=adaptive sensitivity=cautious` changes two values. To turn off the three automatic responses above, use `hearthav settings auto_quarantine=false pause_process=false immune_heal=false`. This leaves existing recovery records and separate system policies in place. Booleans are lowercase. The GUI asks for confirmation when saving enabled download responses. The CLI accepts explicit settings without another prompt. MCP has no settings, process control or file-move tools.

With process watching and deep review on, outside economy mode, the monitor [checks recent launches](../archive/design-notes/BEHAVIOR-RESEARCH.md) on its normal loop, typically every 400 ms when idle. Each check considers at most 24 new PID numbers. A live file warning can trigger one additional full process pass every ten seconds. These checks support review only. [Early warnings](../archive/design-notes/FAST-DETECTION.md) may precede an authoritative scan or [automatic quarantine](../archive/design-notes/RESPONSE-TIMING.md) by several seconds. The separate [in-home execution policy](../archive/legacy-core/SHIELD.md) can stop a direct launch from a marked folder. An administrator can use [existing storage](../archive/legacy-core/MOUNT-POLICY.md) for immediate direct-launch denial and add a [gate for selected interpreters](../archive/legacy-core/INTERPRETERS.md).

Economy mode disables the quicker process check, doubles the sweep and process intervals, samples up to six mapping sets per pass instead of eighteen, caps walks at 75 entries, adds short yields to background work and writes the learning checkpoint about every three minutes. File events retain priority. Reduced sampling can miss more short-lived behavior. Signature loading can still consume considerable CPU and memory.

## Behavioral containment and recovery

Use **HearthImmune active healing & recovery** in Protection to choose whether HearthAV can act on behavior. **Watch running apps** must also be on. To keep process reviews without these actions, leave app monitoring on and use `hearthav settings immune_heal=false`. Check for existing holds separately.

Several documents disappearing as files with extra suffixes appear can trigger a review. Check whether an export, backup or sync job explains it. This name warning alone cannot pause an app. The monitor separately checks which writable handles it could observe, whether the process wrote data and whether sampled files changed. It can miss short saves and shared writers.

A change to a decoy file prompts review. It cannot identify the app that changed it. A verified connection to a decoy socket can lead to a reversible pause. For that connection to trigger termination and document recovery directly, the monitor must also link the process to changes in at least two documents with verified earlier copies, including at least one deletion. Separately, HearthMesh can recommend termination when multiple detection channels agree at its higher threshold. Legitimate programs can trigger these checks.

| If Activity reports | What it means |
| --- | --- |
| M1 or M2 | HearthImmune slowed or paused a process. This can last until you release it. The five-second download timer does not apply. |
| Process termination unconfirmed | The app may have exited or may still be paused. HearthImmune skipped file repair. Check for outstanding holds and review the affected files from a trusted session. |
| Containment and recovery | Check which apps stopped and which files changed. Unsaved work can be lost. Undo cannot restart an app. |
| M5 | HearthImmune recommends checking from a trusted environment. Keep affected files closed and follow the [recovery guide](RESCUE.md). Recording this notice does not start an offline scan. |

**If you believe a normal app was interrupted**

1. Run `hearthav immune status` from your account. Check `live_monitor_active`, `ledger_valid` and `incidents`. Under `active_holds`, match the incident ID and PID to Activity. Only release a process whose behavior and source you trust. If the incident list is unavailable, keep the private recovery data and check the error before proceeding.
2. Substitute the incident ID for `ID` in `hearthav immune thaw ID`. Use `hearthav immune thaw ID --false-positive` when you have confirmed a mistaken hold. For a signed model release, that choice gives the same process up to 15 seconds before an equal or weaker model recommendation can interrupt it again. A stronger recommendation or independent evidence can still trigger action. Check status again if any app remains paused.
3. Run `hearthav immune verify` to check the current configuration and review residual changes. An installer or a deliberate settings edit can account for a difference.
4. For a mistaken file repair, check `pending_undo` and **back up all affected documents first**. The command `hearthav immune undo ID` applies to the whole incident. It can remove a recovered document that was missing before repair or bring back unsafe contents. Use it only if you trust the earlier state. Some files can be undone while others are skipped after later edits or changes of permission. Check each file and the reported failures.

Status lists up to 32 recent incidents per category and reports omitted counts. `unconfirmed_repairs` and `interrupted_undo` indicate that the final outcome is uncertain. Keep the files and recovery records, check the actual versions and use a known-good backup if necessary. Avoid repeating an interrupted operation blindly.

Check `ledger_state` before relying on an empty list. A value of `verified` means the local record passed its checks. A new account can show `uninitialized`. If you see `missing`, `unavailable` or `unverified`, HearthAV cannot confirm the history. An empty or unavailable report in that case cannot tell you whether a process is paused.

**What recovery covers**

HearthImmune keeps limited private copies of selected documents in monitored folders. It works through the folders in batches. An app can write before a copy is available. Storage limits, a restart or a filesystem that cannot safely restore a missing file can also leave a document unrecoverable. Keep independent backups. Software controlling your account can interfere with monitoring and local records.

The startup baseline records selected configuration files when you first enable HearthImmune. The desktop monitor reports startup configuration differences for review. Its live alerts cannot authorize changes to those files. Unrelated settings changes and monitor restarts preserve the previous baseline. Only after checking all changes from a trusted session, stop monitoring, run `hearthav immune baseline` to accept the current configuration, then restart monitoring and verify it. Refreshing during an active session can return `LIVE_BASELINE_IN_USE`. A baseline created after compromise can preserve unwanted settings.

## Managed boot and recovery

The [managed evaluation](../archive/legacy-core/MANAGED.md) waits for every enrolled account. The independent guard and admission watchdog both query [systemd unit state](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.systemd1.html). A monitor must be running under the enrolled account. Its main process must report a fresh activity checkpoint, matching PID and release generation, loaded definition version and date, and current coverage. These reports omit filenames and event contents.

* **Scanner coverage** requires the full engine and current signatures, a completed watch walk and active watches on Downloads, Desktop and Documents. The watch on Documents observes changes. It does not scan every existing document. Changed desktop folders, invalid settings or history, missing kernel policy and gaps in enabled browser monitoring withhold readiness.
* **Queue loss** withholds readiness until the watches are confirmed, work drains and at least 35 seconds pass without another loss. A full live queue or inotify overflow also triggers a new walk. Historical loss counts remain visible. Recovery cannot reconstruct activity that ended during the gap.
* **Independent verification** requires the [timer](../../system/hearthav-verify@.timer) to be enabled and active and a real successful exit from its [service](../../system/hearthav-verify@.service) since timer startup. An idle result expires after 75 seconds. An observer that witnessed the preceding success can allow a new run up to the 240-second service deadline. A failed or unconfirmed verifier blocks readiness. A busy desktop verifier can finish current work, but a request that expires while it holds the lock fails the timer check.

The scanner can report coverage and the verifier can check its queue before a lease exists. Learning stays paused and the timer leaves fresh actions pending until admission. On expiry the file stays in place and a limit event is recorded when the verifier can claim it. A successful timer run confirms that the queue check finished. It cannot prove a particular download was quarantined. Review **Activity** and the vault for individual outcomes.

**After admission, the watchdog withdraws the lease immediately when a check fails and requests recovery.** Even a temporary gap during a normal signature reload can trigger this during the evaluation. A recovered scanner alone cannot restore admission. Review the monitor and verifier journals, restore coverage and follow [managed recovery](../archive/legacy-core/MANAGED.md) from the local console.

For development, from the checkout root in an isolated guest, run `python3 -B -m unittest HearthAV.tests.monitoring.test_watchdog` for offline status fixtures. Run `/usr/bin/python3 -IBS HearthAV/tests/vm/check-watchdog.py --kernel /path/to/vmlinuz` with the [guest prerequisites](../../tests/vm/check-shield.py) and system Python development headers for a disposable, network-free systemd test. It runs the native reader, monitor, verifier and timer under the packaged service restrictions. The fixture replaces package prechecks, the initial guard checkpoint, the signature engine and the kernel status source. It checks startup without a lease, an unprivileged observer, an in-progress run, loss, failure, recovery and shutdown.

## If HearthAV cannot verify settings

**The monitor uses alert-only defaults when it cannot verify your choices.** This turns on the default monitoring and learning options and disables automatic quarantine, brief download pauses and behavioral containment. Check **Activity** and `hearthav audit security`. The desktop relay warns about a settings mismatch or failed activity check. A new installation with no settings file and no previous save starts with defaults.

Use the GUI or `hearthav settings` to make changes. HearthAV checks the effective settings against a digest in the verified activity journal. Guided desktop installations store them in `~/.local/state/hearthav-desktop/preferences.json`. The system package uses `~/.local/state/hearthav/preferences.json`. The binding survives normal pruning. Automatic response also requires the same Downloads path you selected when enabling it.

If you see a mismatch, preserve the file for review and check recent changes to both settings and the XDG Downloads location. After investigating, restore the last verified file and location, or run **`hearthav settings reset`** to replace all choices with defaults. Then reapply your choices, including any automatic actions, and reopen the settings page. Reset requires a verified journal. Keep history and quarantine intact.

The app uses [SQLite writer transactions](https://sqlite.org/lang_transaction.html) to serialize settings updates and checks. A crash between replacing the file and committing the journal can still cause a mismatch. This check catches unrecorded edits. Software controlling your account can also use the normal settings command or interfere with local files and alerts. A valid digest cannot prove who authorized a change.

## When HearthAV can act

![Protection with both brief pauses and automatic quarantine enabled](../images/HearthAV-Automatic.png)

**Guided setup preselects quarantine and brief pauses** for eligible downloads with background monitoring. You can turn them off separately. A live match starts a second full scanner on demand if HearthAV estimates at least 2 GiB of free headroom. It checks the parent monitor, journal, installed version, settings, folder, file identity and definitions again before acting. If checks fail, leave the download closed and review Activity. The pause does not terminate a program.

The separate system package starts with alerts only. Its automatic actions need a running alert relay. The [managed evaluation](../archive/legacy-core/MANAGED.md) also runs a [separate verifier timer](../archive/legacy-core/INTAKE.md#independent-response-and-learning) for each account and rechecks held files before restore. Manual scans and a portable monitor cannot request these actions. Changing a setting cannot undo an action that already happened.

1. A fresh, complete ClamAV signature match must come from a stable file. The live monitor checks the path, SHA-256 and rule against safe decisions. A heuristic, an incomplete scan, a potentially unwanted application or an unusual model score is insufficient.
2. Only files under the Downloads folder bound when enabling the action are eligible. This defaults to `~/Downloads` and supports the [restricted XDG format](../archive/legacy-core/SHIELD.md#folder-selection). The only external location eligible is the verified [Downloads mount on existing storage or a separate volume](../archive/legacy-core/MOUNT-POLICY.md). Hidden roots and mappings to the entire home are ineligible. The [responder](../../src/monitoring/response.py) excludes listed archive and disk-image suffixes. It requires a regular single-link file owned by your account without special bits or write access for others. Group write access is permitted only for the owner's same-named primary group, with no other enumerated primary or supplementary members and no extended access ACL. This supports ordinary `0664` downloads on local user-private-group systems. Accounts supplied by directories that hide membership are outside this model. Quarantine requires the same mount as the vault.
3. The responder verifies the activity chain and reads a bounded queue. A separate sandboxed ClamAV worker must reproduce the signature and digest on the same file. The system package also checks the independent guard. With automatic quarantine enabled and at least 2 GiB of estimated headroom, its [warm responder](../archive/design-notes/WARM-RESPONSE.md) can keep this worker loaded between batches. It retires on a failed health check, loss of consent or headroom below 512 MiB. With pausing off, [eligible SHA-256 matches](../archive/design-notes/DAILY-HASH.md) and [selected raw patterns](../archive/design-notes/DAILY-PATTERN.md) can use a fresh, narrowly scoped on-demand verifier. Starting a full worker on demand can take several seconds. The action must still have a current policy, an unapproved event and unexpired evidence. At most eight requests per three minutes are admitted. A repeated event ID is deduplicated. The updated monitor can record a new event after the three-minute evidence window when a fresh scan confirms the same match. Within that window a consumed request can be renewed for a different file identity, such as a replacement download. Pending duplicates and a restore of the same inode do not qualify for early renewal. An approval for the exact finding still suppresses the action. Expiration, loss of coverage, no desktop session or a failed recheck can leave the file in place. Review the activity log.
4. **Brief pause** only targets a matching native ELF image. The job checks ownership, process identity, the executable and its metadata, skips already stopped or traced targets and signals through a [PID file descriptor](https://man7.org/linux/man-pages/man2/pidfd_send_signal.2.html). A separate [watchdog](../../src/monitoring/resume.py) receives only the selected PID descriptors and private pipes. Up to 16 eligible processes share the same pause. The responder finishes hashing and preparing the vault before stopping them. It targets five seconds and waits for the move and audit commit. The watchdog attempts to resume on a disconnect or after 30 seconds, even if storage is still stalled. This cannot guarantee recovery if both processes are killed. Interrupting a program may disrupt work. If both options are enabled, quarantine can proceed during the pause. The program can resume and continue running after quarantine.
5. **Quarantine** rechecks the authorization inside the vault transaction, rechecks the file identity and metadata from the second scan, rehashes the file and moves it to the existing private vault without overwriting another path. The vault commits a restore proof before the move. If the final audit write fails, check the vault even if Activity reports failure. A pending proof still requires the recorded metadata, inode and digest for manual restore. After a committed restore the vault tries to remove the empty record directory. Review automatic actions with `hearthav audit activity` and `hearthav vault`. Use **Activity → Restore** after verifying a false positive. A file may already have executed. Any same-account attacker can interfere with the user-side components.

### If quarantine or restore is interrupted

Keep affected files closed. Wait for any current move to finish, then check **Activity → Restore**, the original folder and `hearthav audit activity`. In the terminal, `hearthav vault` lists available files on standard output and reports notices separately on standard error. A request or preparation in the activity log does not confirm that the move finished.

- **A quarantine entry has no file to restore.** A move may still be in progress. A record can also remain before a file enters quarantine or after it returns to its original location. Check permissions there. A returned file can still be read-only. An empty list cannot establish where the file went, especially if the [original mount](../archive/legacy-core/MOUNT-POLICY.md) is unavailable.
- **A file in quarantine has unexpected permissions.** A file can reach the private directory before HearthAV makes it owner-read-only. It may still have permission to run. Leave it closed and preserve the entry.

Keep the private state directory, local history and quarantine records together. Compare the file against a known-good source before any recovery. Use **Restore** only for a verified false positive with a listed file. If the expected file is unavailable or its identity or permissions remain uncertain, seek help from a trusted administrator before changing anything. Listing entries does not retry a move or change permissions.

## How learning works

The design borrows a simple idea from immune memory. Repeated low-risk observations provide a reference. Deviations trigger another inspection. The system keeps the decision to interrupt an application separate from the decision to investigate it.

[adaptive.py](../../src/monitoring/adaptive.py) contains two small online autoencoders. Each compresses 12 bounded numbers into five hidden values and reconstructs 12 outputs, using 137 trainable weights and biases. File features include size, executable state, script indicators and entropy. For code the model samples up to 16 KiB spread across the supplied first 512 KiB. For other files it uses the first 8 KiB for patterns and 4 KiB for entropy. Process features include changes in byte counters, mapping types, thread and socket counts. Only selected observations are sampled. No sample code runs. The system does not read process memory contents or inspect network payloads.

A model needs 128 accepted observations and 30 minutes of enabled checkpoint time. A quiet computer may need much longer. Each model accepts at most 64 training updates per minute. Similar files share a 16-update limit within that window. Recent identities are deduplicated in a bounded cache. Eligibility filters exclude file findings and selected higher-risk process observations. Outliers above the live threshold do not train the model. The usual threshold starts with the running mean error plus three, four or five estimated standard deviations. A rolling loss window can lower this threshold, and each sensitivity setting has a floor and ceiling. For scripts or executable text combining a sensitive target with remote, transfer or decoding indicators, the [file model](../archive/design-notes/ADAPTIVE-RESEARCH.md) uses the fixed floor. These scores are heuristics. A high score can request review at most once per model per minute. The `alerts` statistic counts above-threshold observations before rate limiting.

Missing process I/O counters and incomplete maps, descriptor lists or relevant TCP tables prevent that observation from entering the model. The [short-term process correlations](../archive/design-notes/BEHAVIOR-RESEARCH.md) can still review available evidence when I/O counters are missing or learning is off.

The private JSON checkpoint under `~/.local/state/hearthav/baseline-v1.json` stores bounded numeric model data and its authentication tag in one atomic replacement. It includes up to 128 scalar reconstruction errors per model, weight snapshots and aggregate calibration counters, with no input vectors, paths or command lines. Recent identities, update quotas and review cooldowns reset on restart.

The monitor verifies the saved model with the private `baseline-v1.key` file. A missing or invalid tag suspends learning. Ordinary history and scan state have their own privacy boundaries. Startup on a compromised device can teach the wrong baseline. Configuration and profile changes by the same account can alter the result. For an invalid baseline, preserve it as evidence, stop the monitor, move that one checkpoint to private storage and restart from known-good conditions. Never delete the history or quarantine directory to reset learning.
