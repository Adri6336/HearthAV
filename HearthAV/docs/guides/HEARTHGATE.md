# HearthGate

HearthGate checks direct Linux execution requests in directories an administrator selects for enrolled accounts. It starts **off**. Observe with `shadow` first before enabling `enforce`. A gate refusal affects one execution attempt. It leaves the file untouched. All [existing kernel and firewall controls](UNIFIED.md) still apply, including any stricter guarded launch and interpreter policy.

See [the integrated setup and validation guide](HEARTH-DEFENSES.md) to evaluate HearthGate alongside HearthWall.

## Desktop setup

From the account to protect, preview `sh HearthAV-Setup.run --check --unified --gate shadow` using a matching build of [desktop setup](../../README.md). Its single scope is the existing `~/Downloads` directory. Both the home and Downloads must belong to the user, be real directories and prevent shared group or other writes (a user private group `0775` is permitted). Omit `--check` to review the installation prompts. Rerun unified setup with `--gate enforce` or `--gate off` to change the mode. Let setup maintain its own receipt and configuration files.

## Administrator-provisioned directories

Use the matching core package with `hearthd`, the confined `hearth-scan-worker`, `hearth-gate.service` and the separate `hearth-gate` system account. The current worker needs x86-64 Linux, Landlock and seccomp. The companion also needs fanotify access permissions, `openat2`, inotify, procfs and the daemon's Unix socket ACLs.

For a separately administered core installation, first confirm the numeric UID in `/etc/hearthd/enroll` owns the intended desktop home. Create a regular, root-owned UTF-8 file at `/etc/hearthd/gate` under the same trusted configuration directory. Both services must be able to read it. Use a single link, no group or other write permissions, and a maximum of 4 KiB. A missing or zero-byte file disables the component.

For example, to observe two directories for account 1000, use the following contents.

```text
1000 shadow /home/alex/Downloads
1000 shadow /home/alex/Incoming files
```

- Supply one decimal UID, one mode and one absolute path per line. Use a single space between fields. Paths can contain embedded spaces. Blank lines, comments, quotes around paths, duplicate paths, trailing slashes and expansion syntax are unsupported.
- The UID must be enrolled and between 1000 and 59999. Use one mode per account and up to 64 directories in total. Replace `shadow` with `enforce` for that account only after reviewing its results.
- Use real directories one to twelve levels below `/home/<account>`. The name is literal. The administrator supplies the mapping. `/home` must be root-owned. Each subsequent component must belong to the configured UID. All components must prevent group and other writes. A separate local home mount is supported. Symlinks and nested mounts below it are rejected.
- Supported filesystem checks cover ext4, XFS, Btrfs, tmpfs and ramfs. One unsafe or unavailable scope prevents activation of this companion generation. Other daemon controls continue independently.

Apply a reviewed change by restarting `hearthd.service` during maintenance. The daemon starts the companion automatically. It checks the confined scanner with a clean sample, the test marker and a read-only copy of the installed unit at `/usr/lib/systemd/system/hearth-gate.service` before reporting readiness. On a configured system check `systemctl status hearth-gate.service` and the root command `hearth-ctl gate-status` after worker startup. A running daemon alone does not indicate active execution checks. Configuration is read at startup. To disable the component, empty the file and restart the daemon. Use the [managed maintenance procedure](../archive/legacy-core/MANAGED.md) for managed installations.

## Interpret a decision

Each enrolled directory uses [fanotify permission events](https://man7.org/linux/man-pages/man7/fanotify.7.html) for direct children. The helper accepts only a regular file owned by the scoped UID when the executing thread's real, effective, saved and filesystem UIDs all match. It bypasses PID 1, other accounts, set-ID credential transitions and system-owned files. No mount-wide or recursive permission marks are used. Enroll each desired subdirectory separately.

The gate cannot cover ordinary file reads by interpreters, executable mappings, unmarked aliases, or execution outside the selected directories. Changing a mount or replacing a directory can leave a gap. A watched directory move, removal or attribute change tears down the current marks and requests re-enrollment through the service manager. Check coverage after changing a home or mount. A successful scan is a point-in-time file observation.

| Tier | Evidence | Result in enforce mode |
| --- | --- | --- |
| T0 | Complete scan without a finding, including a verified cache hit | Allow |
| T1 | Weak evidence or incomplete scan | Allow. Incomplete scans affect coverage. |
| T2 | Reviewable Probe result, broad correlations, YARA heuristic alone or a demoted finding | Allow and report `gate.review` |
| T3 | Complete scan with an eligible individual Probe signal of severity at least 8 | Deny and report `gate.denied`, subject to safeguards |
| T4 | Eligible individual signal of severity at least 8.5 plus a YARA match, or the built-in deterministic test marker | Deny and report `gate.denied`. The two-engine heuristic remains reversible. |

Gate permits heuristic refusal only for [selected stage and rule pairs](../../core/bins/hearth-scan-worker/src/gate.rs) and a total score of at least 8. A high combined score can come from unrelated operations in a legitimate utility. New rules and broad correlations alone stay advisory, including when a YARA match is also present. The strongest eligible signal supplies the reversal identifier for the rule.

Both heuristic engines inspect static bytes. Their agreement does not establish observed runtime behavior. The deterministic control is the worker's small EICAR test signature. It verifies the decision path and provides no general malware detection guarantee. Shadow mode permits every execution from this component and reports T2 through T4 findings as reviews.

## Review and reverse

The root command `hearth-ctl gate-status` reports `configured`, `active`, `healthy`, per-account counters and `recent` reversible denials. Each recent entry contains an ID, UID, PID, tier and a rule class (`probe` or `dual`). Entries expire after 24 hours. Check the event, file ownership and provenance independently. A PID can be reused.

For a confirmed false positive on an unmanaged host, run `hearth-ctl gate-reverse ID` as root with the decimal ID from the current list. A reply of `queued` acknowledges submission. Confirm the entry disappears and review the next attempt. This permits a retry through HearthGate only. The exception is bound to UID, device, inode, content digest and Probe rule for up to 24 hours. Two distinct reversals for the same UID and rule within that interval demote that rule to T2 for that account for up to seven days. The exception and suspended-rule lists each hold at most 256 entries in memory. A companion restart clears all exceptions, demotions, pending IDs, counters and cache entries.

Additional heuristic denials become reviews after five distinct denials for one UID or 32 across the host in five minutes, or while 64 recent entries are pending. Repeated attempts on an already denied file remain denied without consuming that budget. Loss of daemon telemetry immediately requests demotion of heuristic denials. If the companion drops a finding under notification pressure, it also demotes subsequent heuristic denials for that account until restart. Denial audit records have a separate bounded budget so a burst of reviews cannot consume their allowance. The deterministic test signature stays independent of these safeguards. Managed policy disallows live reversal. A configured managed deployment requires a matching, active and healthy generation for readiness.

## Verify coverage

The enrolled desktop receives only that account’s mode, number of scopes, flags and five counters. The account-level `hearth-ctl status` prints a short description. Its existing `--require-enforcement` check evaluates the kernel file and firewall policies separately. Use the root Gate report to verify the companion. Desktop status contains no file path, content digest or other account’s activity. `coverage.gate` signals a coverage problem. Counters refresh about once a second.

| Field | Meaning |
| --- | --- |
| `configured` | An account scope is configured. Invalid host configuration can also report configured with mode off. |
| `active` | The authenticated companion recently reported a ready worker. |
| `healthy` | Active with no incomplete scans or overflows this generation, and telemetry available where enforcement needs it. |
| `checked`, `denied`, `reviews` | Complete decisions, refusals and reported advisory decisions |
| `incomplete`, `timeouts` | Missing decisions and the subset that exceeded the userspace deadline |
| `hits`, `fast` | Root-only counts of verified cache hits and complete decisions within 5 ms |
| `excluded`, `demoted`, `overflows` | Root-only counts of out-of-policy events, demoted heuristics and queue or notification pressure |

The supervisor drops its bootstrap capabilities before launching the worker and processing events. The worker receives read-only descriptors on a private socket. It verifies a complete read up to 16 MiB and checks file metadata again. Its 1,024-entry cache holds only clean decisions and checks the full digest, owner, device, inode and change time on every lookup. The supervisor must confirm a timely, delivered clean decision before the worker can reuse it. An unchanged name cannot authorize a replacement. The supervisor rechecks descriptor metadata and process credentials before replying.

The nonblocking supervisor permits up to 32 outstanding requests. It aims to answer within 50 ms, allowing execution after a 45 ms userspace budget including worker queue time. That budget starts at kernel dequeue. Kernel backlogs, scheduling and a stalled host can increase total latency. A file below the size limit may still exceed the time budget, especially a large binary or archive. Late replies are discarded. Oversized input, queue pressure, a missing worker or a missed deadline fail open and leave a coverage gap. A stuck scanner triggers companion recovery after two seconds. Closing the permission group releases waiters. The supervisor and daemon exchange heartbeats, and systemd watches the supervisor. The boot flags `hearth.safemode=1` and `avfw.safemode=1` each disable the gate. For troubleshooting inspect `journalctl -u hearth-gate.service -u hearthd.service` and the account's status before retrying.

## Developer checks

From `HearthAV/core` run the worker's descriptor tests and the daemon's live-feature unit tests with the [core build prerequisites](UNIFIED.md).

```sh
cargo test --locked -p hearth-ipc -p hearth-scan-worker
cargo test --locked -p hearthd --features live service::gate
```

To compare first checks with immediate repeats on three disjoint blocks of Debian package files, run this read-only worker test on a system with a sufficiently large local dpkg inventory.

```sh
python3 -IB tests/worker_controls.py target/release/hearth-scan-worker --gate --replication --per-group 300
```

The test checks installed file content against the local package inventory and passes read-only descriptors to a confined worker. It never executes the samples or marks a directory. Reported microseconds cover the worker round trip over a local socket with the file already open. They exclude the kernel permission wait, queuing in a live Gate service and final policy checks. The worker receives confirmation only for complete, timely clear results. The sample does not establish field detection or false-positive rates.

For the [disconnected lifecycle guest](../../core/bpf/tests/gate_lifecycle.py), follow the [guest prerequisites](../../core/bpf/README.md). Supply the guest kernel path in `KERNEL` and use the release build for timing checks.

```sh
cargo build --release --locked -p hearthd -p hearth-ctl -p hearth-scan-worker --features hearthd/live
python3 -I bpf/tests/guest.py --daemon target/release/hearthd --kernel "$KERNEL" \
    --systemd --defenses target/release --gate-lifecycle
```

The fixture checks descriptor isolation, cached file replacement, worker and daemon recovery, scope changes and shutdown. Expect `HEARTH_GATE_LIFECYCLE_PASS` and `HEARTH_DAEMON_PASS`. For broader integration checks use the combined defenses guest with its matching firewall modules. Use inert fixtures owned by the enrolled account, a clean executable and a file containing the scanner's test marker. Check shadow and enforce outcomes, unchanged-file cache hits, the root and out-of-scope exclusions, a paused worker, a late response, reversal, service stop and empty configuration. Inspect timeout counts separately from successful decisions. Other kernel controls can independently refuse a launch.
