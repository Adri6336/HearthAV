# Choosing protection in HearthAV 4

Use **Overview** to start a scan. **Activity** shows the last 250 findings in the current view. Choose a row for evidence, safe decisions or quarantine. Open **Protection** to control what the installed monitor observes and how it responds. **Advanced** shows coverage, profile status and performance controls. Save changes on either settings page. A running monitor rereads preferences about every ten seconds. A previously scheduled sweep may still finish on the old schedule.

![Advanced settings on Pop!_OS](HearthAV4-advanced.png)

The [in-home Downloads execution barrier](SHIELD.md) and the [dedicated noexec volume](MOUNT-POLICY.md) are separate administrator options. Neither depends on these 14 preferences or per-file approvals.

## Defaults and controls

| CLI name | Default | Choices and implications |
| --- | --- | --- |
| `learn` | true | Update local profiles during monitoring. Turning it off suspends training and novelty reviews. It retains the saved profile. |
| `watch_processes` | true | Inspect visible processes belonging to your account. Turning it off disables process observations. |
| `inspect_maps` | true | Include bounded executable mapping, I/O and socket-count observations for eligible processes. |
| `browser_watch` | true | Observe selected extension files, manifests and native messaging registrations. See [browser scope](INSPECTION.md#browser-files). |
| `developer_watch` | true | Check selected user Python startup files, Cursor and VS Code MCP settings, Claude settings and ~/.mcp.json. |
| `deep_review` | true | For selected file outliers inspect another 512 KiB at the midpoint or tail. A process outlier can request a scan of its on-disk executable under your home directory. |
| `auto_quarantine` | false | Enable reversible quarantine of eligible confirmed downloads during a managed desktop session. |
| `pause_process` | false | Enable a five-second pause of one eligible running native download. Requires process monitoring. |
| `energy` | adaptive | adaptive, performance or economy. Automatic uses the power supply's reported discharging state. |
| `sensitivity` | balanced | cautious, balanced or sensitive. Only the model threshold changes. |
| `sweep_minutes` | 15 | 5, 15, 30 or 60 between reconciliation walks. |
| `process_seconds` | 3 | 2, 3, 5 or 10 between scheduled process samples. The quicker check below runs independently. Short-lived activity can be missed. |
| `batch_size` | 300 | 50, 150, 300 or 600 directory entries per walk batch. |
| `burst_count` | 30 | 15, 30, 60 or 120 distinct documents changed within ten seconds for a bulk-change warning. |

Use `hearthav settings` to view the stored choices. For example, `hearthav settings energy=adaptive sensitivity=cautious` changes two values. To return to alerts only, use `hearthav settings auto_quarantine=false pause_process=false`. Booleans are lowercase. The GUI asks for confirmation when saving enabled responses. The CLI accepts explicit settings without another prompt. MCP has no settings, process control or file-move tools.

With process watching and deep review on, outside economy mode, the monitor [checks recent launches](BEHAVIOR-RESEARCH.md) on its normal loop, typically every 400 ms when idle. Each check considers at most 24 new PID numbers. A live file warning can trigger one additional full process pass every ten seconds. These checks support review only. [Early warnings](FAST-DETECTION.md) may precede an authoritative scan or [automatic quarantine](RESPONSE-TIMING.md) by several seconds. The separate [in-home execution policy](SHIELD.md) can stop a direct launch from a marked folder. An administrator can use [existing storage](MOUNT-POLICY.md) for immediate direct-launch denial and add a [gate for selected interpreters](INTERPRETERS.md).

Economy mode disables the quicker process check, doubles the sweep and process intervals, samples up to six mapping sets per pass instead of eighteen, caps walks at 75 entries, adds short yields to background work and writes the learning checkpoint about every three minutes. File events retain priority. Reduced sampling can miss more short-lived behavior. Signature loading can still consume considerable CPU and memory.

## If HearthAV cannot verify settings

**The monitor uses alert-only defaults when it cannot verify your choices.** This turns on the default monitoring and learning options and disables both automatic actions. Check **Activity** and `hearthav audit security`. The desktop relay warns about a settings mismatch or failed activity check. A new installation with no settings file and no previous save starts with defaults.

Use the GUI or `hearthav settings` to make changes. HearthAV checks the effective settings in `~/.local/state/hearthav/preferences.json` against a digest in the verified activity journal. The binding survives normal pruning. Automatic response also requires the same Downloads path you selected when enabling it. An older 4.0 journal can establish the settings from a complete sequence of saved changes. An older opt-in applies only to `~/Downloads`.

If you see a mismatch, preserve the file for review and check recent changes to both settings and the XDG Downloads location. After investigating, restore the last verified file and location, or run **`hearthav settings reset`** to replace all 14 choices with defaults. Then reapply your choices, including any automatic actions, and reopen the settings page. Reset requires a verified journal. Keep history and quarantine intact.

The app uses [SQLite writer transactions](https://sqlite.org/lang_transaction.html) to serialize settings updates and checks. A crash between replacing the file and committing the journal can still cause a mismatch. This check catches unrecorded edits. Software controlling your account can also use the normal settings command or interfere with local files and alerts. A valid digest cannot prove who authorized a change.

## When HearthAV can act

**The desktop default is alerts only.** The following opt-ins are limited to the managed desktop installation while its alert relay is running. Manual scans and a portable monitor cannot request these actions. Changing a setting cannot undo an action that already happened.

1. A fresh, complete ClamAV signature match must come from a stable file. The live monitor checks the path, SHA-256 and rule against safe decisions. A heuristic, an incomplete scan, a potentially unwanted application or an unusual model score is insufficient.
2. Only files under the Downloads folder bound when enabling the action are eligible. This defaults to `~/Downloads` and supports the [restricted XDG format](SHIELD.md#folder-selection). The only external location eligible is the verified [Downloads mount on existing storage or a separate volume](MOUNT-POLICY.md). Hidden roots and mappings to the entire home are ineligible. The [responder](response.py) excludes listed archive and disk-image suffixes. It requires a regular single-link file owned by your account with no special mode bits or group/other write access. Quarantine requires the same mount as the vault.
3. The desktop responder reads a bounded queue and verifies the activity chain and guard status. A separate sandboxed ClamAV worker must reproduce the signature and digest on the same file. With automatic quarantine enabled and at least 2 GiB of estimated headroom, the [warm responder](WARM-RESPONSE.md) can keep this worker loaded between batches. It retires on a failed health check, loss of consent or headroom below 512 MiB. With pausing off, [eligible SHA-256 matches](DAILY-HASH.md) and [selected raw patterns](DAILY-PATTERN.md) can use a fresh, narrowly scoped on-demand verifier. Starting a full worker on demand can take several seconds. The action must still have a current policy, an unapproved event and unexpired evidence. At most eight requests per three minutes are admitted. A repeated event ID is deduplicated. Expiration, loss of coverage, no desktop session or a failed recheck can leave the file in place. Review the activity log.
4. **Brief pause** only targets a matching native ELF image. The job checks ownership, process identity, the executable and its metadata, skips already stopped or traced targets and signals through a [PID file descriptor](https://man7.org/linux/man-pages/man2/pidfd_send_signal.2.html). A separate timer attempts to resume if the responder dies. This cannot guarantee recovery if both processes are killed. Interrupting a program may disrupt work. If both options are enabled, quarantine can proceed during the pause. The program can resume and continue running after quarantine.
5. **Quarantine** rechecks the authorization inside the vault transaction, rechecks the file identity and metadata from the second scan, rehashes the file and moves it to the existing private vault without overwriting another path. No deletion is requested. Review automatic actions with `hearthav audit activity` and `hearthav vault`. Use **Activity → Restore** after verifying a false positive. A file may already have executed. Any same-account attacker can interfere with the user-side components.

## How learning works

The design borrows a simple idea from immune memory. Repeated low-risk observations provide a reference. Deviations trigger another inspection. The system keeps the decision to interrupt an application separate from the decision to investigate it.

[adaptive.py](adaptive.py) contains two small online autoencoders. Each compresses 12 bounded numbers into five hidden values and reconstructs 12 outputs, using 137 trainable weights and biases. File features include size, executable state, script indicators and entropy. For code the model samples up to 16 KiB spread across the supplied first 512 KiB. For other files it uses the first 8 KiB for patterns and 4 KiB for entropy. Process features include changes in byte counters, mapping types, thread and socket counts. Only selected observations are sampled. No sample code runs. The system does not read process memory contents or inspect network payloads.

A model needs 128 accepted observations and 30 minutes of enabled checkpoint time. A quiet computer may need much longer. Each model accepts at most 64 training updates per minute. Similar files share a 16-update limit within that window. Recent identities are deduplicated in a bounded cache. Eligibility filters exclude file findings and selected higher-risk process observations. Outliers above the live threshold do not train the model. The usual threshold is the larger of an absolute floor and the running mean squared error plus three, four or five estimated standard deviations. For scripts or executable text combining a sensitive target with remote, transfer or decoding indicators, the [file model](ADAPTIVE-RESEARCH.md) uses the fixed floor. The [short-term process correlations](BEHAVIOR-RESEARCH.md) also work when learning is off. These are heuristic thresholds. Scores are not calibrated probabilities of infection. Alerts are rate-limited to one per model per minute.

The private JSON checkpoint under `~/.local/state/hearthav/baseline-v1.json` stores bounded numeric model data. It contains no training samples, file paths or command lines. Ordinary history and scan state have their own privacy boundaries. Startup on a compromised device can teach the wrong baseline. Configuration and profile changes by the same account can alter the result. For an invalid baseline, preserve it as evidence, stop the monitor, move that one checkpoint to private storage and restart from known-good conditions. Never delete the history or quarantine directory to reset learning.
