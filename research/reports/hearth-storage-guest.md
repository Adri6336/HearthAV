# Disposable guest storage protocol

Predeclared against the integrated snapshot `1354478`. [The private storage tests](hearth-storage.md) simulated write failures and exercised SQLite's own connection page limit. This separate acceptance control asks whether a full, isolated Linux tmpfs produces the expected behavior under the guest kernel. The operator provisions the VM and runs the trial. Do not run a pressure test on a development host.

## Boundaries

- Require an explicit disposable-guest flag, isolated Python with bytecode and site setup disabled, an ordinary non-root account, nodename `hearth-rescueqa` and an exact KVM result from the system virtualization check. Use a trusted portable source tree and inert plain text. Replace the external scanner process with a deterministic local verdict. Do not load native signatures, send notifications, contact services, use the network or change system configuration.
- Use only a dedicated, newly mounted, empty `/mnt/hearth-space`. Require a unique tmpfs with its own mount ID, no nested or second alias mount, private account ownership, mode `0700`, `rw,nosuid,nodev,noexec`, and capacity exactly 12 or 16 MiB. Pin and revalidate it. Restrict the trial process's filesystem writes to the mount with unprivileged Landlock. Reject missing prerequisites. The script neither mounts nor unmounts anything.
- Keep all input, history and quarantine data beneath a new private home there. Bound each full-volume interval with a single unnamed disposable file, a capacity check, a fixed reservation budget and a finite operation count. Require zero available blocks and a real ENOSPC result on a one-byte probe. Release the descriptor on every exit. Do not retain filler or touch any other filesystem for the experiment. Report classifications and counts on stdout, with no names, paths, input content or hashes in the output.

## Acceptance criteria

1. Establish a clean negative scan of the ordinary note and a verified earlier history entry. Inspect two ordinary notes through the manual CLI, providing one synthetic match from the fake signature engine. Trigger the first reservation only when saving that match. Use the real event writer, database and error path. Require a database-full error, local match evidence and incomplete guidance, exit 2 with no success summary, and preservation of the exact earlier event prefix. The failed detection must not be counted as committed. Require a valid ledger after reopening. Remove pressure, require a healthy retry with exit 1, and verify both inputs, the exact persisted match and the earlier history.
2. Begin a normal user-requested isolation of the synthetic positive. Trigger a separate reservation after the request commits and immediately before writing its exclusive metadata. Require a real ENOSPC failure before the move, no orphan payload or proof and intact file identity, mode and bytes. Remove pressure and require a successful, hash-bound isolation and restore. The other note must remain unchanged. Reopen the history, verify it and confirm the restored data and private state.
3. Any unexpected result, missing guard, absent ENOSPC witness or ambiguous fixture is an invalid or failed trial. Never report an unrun trial as a pass. Preserve ambiguous state for operator inspection in the disposable guest. Test only guard logic and non-pressure fixture paths while authoring.

A tmpfs limit measures constrained guest storage. It does not reproduce physical device faults, a full system volume, reboot durability, desktop behavior under pressure or actual scanner detection efficacy. No administrator actions are implemented by this helper.

## Operator instructions

Use one disposable x86-64 Ubuntu KVM boot named `hearth-rescueqa` with Landlock ABI 3 or newer. As a separate setup step, provision an empty 16 MiB or 12 MiB tmpfs at exactly `/mnt/hearth-space`. The guest's ordinary account must own the mount root, with its primary group and mode `0700`. Require `rw,nosuid,nodev,noexec`. The existing `/mnt` parent must be root-owned without group or other write permission. Do not use a bind mount, nested mount, alias, shared folder, existing volume or a filesystem with other writers.

Provide a trusted checkout of the matching HearthAV source in an absolute canonical directory outside the mount. The argument points directly to the directory containing `hearthav`, `scanner.py`, `events.py`, `vault.py`, `hearthprobe.py` and the remaining Python modules. Use the portable source without a desktop-install marker. Pass the script's own path separately. Capture stdout through the guest console or a pipe. Under the ordinary account, use the following command with the two source paths substituted.

```sh
/usr/bin/python3 -IBS /absolute/path/to/guest_storage.py --disposable-guest --source /absolute/path/to/HearthAV
```

In `10e92dd` the helper's SHA-256 is `a67978262e04813dd64abcd73c5367dafc3d144510a8649a0b8d137eb8f75d7b`. Supply the guest's kernel, product revision and trial identifier alongside the output when recording results. A successful run requires exit 0 and four JSON lines, ending with `stage=complete` and `accepted=true`. The earlier stages are `ready`, `manual` and `quarantine`. Treat an incomplete row, signal, timeout, missing output or any other exit as a failed or invalid trial. Preserve the partial result and investigate before repeating. The private test home remains for inspection. Start any repetition on a newly provisioned, empty dedicated tmpfs.

The helper mounts nothing. It pins the existing mount, verifies the filesystem and account, and applies process-local Landlock restrictions before creating a private home. It permits one unnamed-file reservation per stage, at most two reservations in sequence. Each uses exactly the remaining reported free bytes on that mount and one additional one-byte write attempt to witness ENOSPC. The maximum simultaneous reservation is 16 MiB. Each descriptor closes in a finally block. Releasing the reservation before the interruption or failure record deliberately tests a short outage followed by recovery.

For the scanner control, checkpoint and truncate the private SQLite WAL after the scan start so an existing frame cannot hide an allocation failure. Require SQLite error 13 and no outstanding transaction. Compare committed events, activity order and chain entries before failure, after reopening and after retry. The final exits in order must be 0 for the benign control, 2 for incomplete history and 1 for the recovered synthetic positive. The quarantine control holds the reservation only across the new metadata descriptor's lifetime and requires an independent ENOSPC from the application. Verify the same original inode, permissions and content on both notes, the read-only private payload during healthy isolation and a verified journal after restore.

## Authoring checks

Seven pure controls in [test_guest_storage.py](../benchmarks/test_guest_storage.py) passed via `python3 -IBS research/benchmarks/test_guest_storage.py`. They cover explicit opt-in, account and VM refusals, mount identity, flags and capacity, order and credit, path and activity restrictions, and release on error with inert descriptor sentinels. A separate mock-only rehearsal used a temporary private home, a synthetic signature result, simulated SQLite-full and simulated metadata ENOSPC. Real reservation APIs, Landlock installation, external launches, signals and connections were blocked during the rehearsal. Python 3.10 delivered the SQLite audit path as bytes. The gate now compares the exact filesystem encoding for path objects, strings and bytes. The rehearsal then passed with the external-operation and SQLite path checks active before loading application modules.

The authoring checks did not mount a filesystem, allocate pressure or run the guest. Only an independently recorded VM result can establish this acceptance control.

## Guest acceptance on 20 December 2026

The [recorded runs](../benchmarks/hearth-storage-guest.json) used the checked portable sources from `880e8e6`, the harness hash above and an isolated Ubuntu 24.04 x86-64 KVM guest. Linux 6.8.0-155-generic, Landlock ABI 4, CPython 3.12.3 and SQLite 3.45.1. Each trial ran as an unprivileged user in a distinct private mount namespace. The parent discarded the RAM filesystem by leaving the namespace after each trial. All four required stages completed in each case. No host disk pressure or change to the guest system volume was required.

| Fresh tmpfs | Bytes reserved during history error | Bytes reserved during metadata error | History before retry → after | Restore |
| ---: | ---: | ---: | ---: | --- |
| 16 MiB | 16,678,912 | 16,666,624 | 1 → 2 | Passed |
| 12 MiB | 12,484,608 | 12,472,320 | 1 → 2 | Passed |
| 16 MiB | 16,678,912 | 16,666,624 | 1 → 2 | Passed |

Each run produced a real SQLite full error and a real metadata write failure. All six independent checks for ENOSPC across the three pairs of reservations passed. In every trial the manual scan returned 0, 2 and 1 for the clean, interrupted and successful retry cases. The first finding stayed visible while storage was unavailable. The earlier activity survived. The vault kept the original note accessible on failed preparation and returned it unchanged after a later successful isolation and restore. Both synthetic files were intact and the history verified.

These runs measure application recovery after a short local failure with space restored for subsequent records. Persistent exhaustion, crash consistency, hardware writeback errors, a failed graphical notification channel and the accuracy of a malware verdict remain outside this test.
