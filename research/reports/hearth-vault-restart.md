# Quarantine and restore after process interruption

Start with `bcb1aac7c82b4d0178eb9e678bceb16facef7880` on `codex/hearth-vault-restart`. This extends the [original vault safety checks](hearth-blue.md) and [storage interruption review](hearth-storage.md). Both exercised Python exception handling. Immediate process exit omits exception cleanup, final logging, explicit database rollback and descriptor cleanup in Python. This review covers the state visible through a fresh process on a running Linux kernel. Power failure, drive durability, reboot and physical media recovery require separate evidence.

## Registered method

Use a separate owner-only temporary home for each trial and one harmless synthetic text note. The file's initial mode is 0750, a deliberate permission marker on inert text. Never execute the note. Preserve its identity, owner, group, link count, modification time and bytes. Exercise the ordinary local home path only. Replace the managed-policy, independent checkpoint and external-vault lookups with a local unmanaged fixture. Keep the real SQLite activity chain, file identity and digest checks, no-overwrite rename, fsync calls, metadata and transaction boundaries. Do not send signals or launch services, a scanner or a responder.

Each actor process calls `os._exit(86)` only at the selected stage. Intercept calls at the application boundary and require the expected exit code. Start each restore trial with a completed local quarantine before arming the chosen stop. Open a second interpreter with only that trial's private home and read the activity prefix, proof rows, published inventory and filesystem. Require a valid verified history and exactly one surviving file at its expected location. No observation or restart may authorize a file operation, discard evidence, infer success from a request, or cause automatic cleanup. Separately exercise explicit manual recovery only on known disposable files with a visible, verified payload. Do not change the trust, identity, policy, destination or integrity requirements.

The table gives expected observations before running the trials. “Prepared” is a committed preparation record and matching pending proof. “Held” is a committed quarantine record and matching final proof. A restore request retains that final proof until the restore transaction commits. A stage inside a transaction must not publish the uncommitted record or binding. Permissions are octal.

| ID | Exit boundary | Location and mode | Last manual activity | Proof |
| --- | --- | --- | --- | --- |
| Q1 | Quarantine request committed, before file preparation | Original 0750 | quarantine_requested | None |
| Q2 | Private metadata and parent directories synced and checked | Original 0750 | quarantine_requested | None |
| Q3 | Preparation row and proof inserted, before commit | Original 0750 | quarantine_requested | None |
| Q4 | Preparation committed, immediately before rename | Original 0750 | quarantine_prepared | Prepared |
| Q5 | Immediately after successful rename, before post-move checks | Payload 0750 | quarantine_prepared | Prepared |
| Q6 | Permission change and file sync complete | Payload 0400 | quarantine_prepared | Prepared |
| Q7 | Parent directories synced and moved file verified | Payload 0400 | quarantine_prepared | Prepared |
| Q8 | Quarantine row and final proof staged, before commit | Payload 0400 | quarantine_prepared | Prepared |
| Q9 | Quarantine committed, before returning its ID | Payload 0400 | quarantined | Held |
| R1 | Restore request committed, before proof lookup | Payload 0400 | restore_requested | Held |
| R2 | Immediately before accepted restore rename | Payload 0400 | restore_requested | Held |
| R3 | Immediately after successful rename, before post-move checks | Original 0400 | restore_requested | Held |
| R4 | Permission change and file sync complete | Original 0750 | restore_requested | Held |
| R5 | Parent directories synced and moved file verified | Original 0750 | restore_requested | Held |
| R6 | Restore row and proof removal staged, before commit | Original 0750 | restore_requested | Held |
| R7 | Restore committed, before private metadata cleanup | Original 0750 | restored | None |
| R8 | Empty record cleanup finished, before returning the path | Original 0750 | restored | None |

## Reporting hypotheses and acceptance

1. A move can complete before the permission change or final history entry. A prepared payload may consequently retain the original permissions. The private directory still limits access. The user should know that file permissions and operation completion remain uncertain.
2. An interrupted restore can leave a read-only file at its original path. A metadata record without a payload might also be a preparation, an operation still in progress or a committed restore awaiting cleanup. Keep such records out of the restore choices. Do not infer location, identity, safety or successful completion from an absent payload.
3. A prior preparation or a retained record must not obstruct explicit recovery of another eligible item. Recheck the healthy, no-record case, mixed inventory, active operations and interrupted records without granting a new action or exposing filenames through status warnings. Treat any public-facing ambiguity as a finding before proposing changes. Keep diagnostics bounded.

## Measurements before product changes

The harness in `25c97d8` matched every predicted row on the local Linux filesystem. All 17 actors exited at the selected boundary with code 86. All 17 fresh interpreters found one expected note with unchanged bytes, identity, owner, group, link count and modification time. Every verified activity prefix and proof matched the table. The authority to restore was checked separately with the existing `held` implementation. Four explicit restore controls at Q5, Q8, Q9 and R2 returned the original note and permissions, committed the manual restore and retired its proof. No cleanup runs as a result of merely observing these states.

Inventory reporting did miss two conditions. The checks below replayed actual interrupted states through the command's listing path and the desktop restore chooser with GTK objects replaced and confirmation disabled.

| Case | Observation before correction |
| --- | --- |
| Q1 and R8 | Zero CLI rows and no stderr. Desktop reported empty. No records remained. |
| Q4, R3 and R7 | The same empty status and no stderr despite a remaining private entry without a payload. The original at R3 was still 0400. Q4 and R7 had the ordinary original mode. |
| Q5 | Same single ordinary listing and dialog as Q6 and Q9. No permission warning despite the observed 0750 payload inside its private 0700 directory. |
| Q6, Q9 and R2 | One owner-read-only file available, no special warning required from the file mode. Inventory alone cannot confirm an activity outcome. |

Keep ordinary rows, exit codes, selections and every restore guard. For the existing snapshots of payload absence or unexpected permission bits, emit two possible coalesced messages without filenames, IDs, ownership or declarations of success or failure. Keep command notices on stderr. Include guidance in the existing dialog for mixed inventory and in the status area when there is no selectable payload. Avoid another scan or database query. No replay, deletion or mode adjustment follows from a notice.

A record without a payload is compatible with an active operation and with the completed R7 state. A permission difference alone does not establish its origin. Avoid attributing these observations to a particular cause. Keep diagnostic memory bounded independently of entry count.

## Correction and negative controls

The new `0647609` inventory option coalesces at most two fixed notices using the existing file metadata reads. It keeps the output rows and choices intact. Before correction both the missing-payload and mixed-state tests failed. Afterward all 43 inventory, vault, storage and simulated mount controls passed. A snapshot during active preparation issued the observation without describing the request as failed or successful. The next normal listing was quiet. An ordinary verified item in a mixed inventory still restored explicitly.

All 17 stages were replayed through the actual CLI listing and a simulated GTK dialog. Q2–Q4 and R3–R7 produced the missing-payload notice. Only Q5 showed an unexpected mode. The remaining eight states were quiet. The CLI returned zero with exactly one unchanged row per listed file. The desktop selected only files present. The [protection guide](../../HearthAV/PROTECTION.md#if-quarantine-or-restore-is-interrupted) explains the limits of these observations.

Two final controls check the boundaries of **explicit** recovery, without retrying anything automatically. After Q5, Q8, Q9 and R2, create an ordinary second note at the original name before a separate manual request. It must survive unchanged and the held note and proof must remain. After R3, R6 and R7, supply the previous ID to a manual restore request. An unavailable payload must never be treated as a completed move, a missing proof cannot imply isolation, and the prior note and permissions must remain unchanged. The active proof check currently advises leaving an item isolated even before inspecting either file location. Test whether that guidance fits all three observed states.

All seven additional controls preserved their exact files, modes, proof rows and previous activity. Each explicit unsuccessful request appended only `restore_requested` and `restore_failed` to a verified history. The four occupied destinations produced EEXIST without replacing either note. R3 and R6 reported ENOENT and asked the user to check the original location. R7 had no proof and the completed note was at its original name in mode 0750. That request told the caller to “Leave isolated for manual review.” The file had already returned. Make the missing-proof diagnostic location-neutral, retain the existing rejection type and never infer a location or advise permission changes from a missing proof.

The missing-proof refusal in `3d21385` now requests inspection of both locations and Activity. All seven additional manual controls passed again, including retained private metadata at R7. The final neighboring selection passed all 44 tests, comprising 18 vault safety checks, five inventory checks, 15 quarantine and history storage checks and six simulated mount-policy cases. The restart module separately passed both tests covering the 17 primary trials and the four positive manual controls. No application cleanup or recovery step was added.

## Local reproduction

Run from the checkout root as an ordinary unprivileged user with Python 3.10 or later. Optionally set `TMPDIR` to a private writable directory outside the source directory, on the filesystem of interest. The fixture uses separate actor and observer interpreters. Only the children receive a replacement home and working directory. The parent removes its own disposable fixture after collecting the result.

```sh
/usr/bin/python3 -IBS HearthAV/test_vault_restart.py --matrix --notices
/usr/bin/python3 -IBS HearthAV/test_vault_restart.py Restart.test_explicit_restore_with_a_prepared_or_final_proof -v
/usr/bin/python3 -IBS HearthAV/test_vault_inventory.py -v
```

The first command emits one JSON object per stage. The `notices` count is 1 for Q2–Q5 and R3–R7, otherwise 0. Each observer also checks which notice applies. Omitting `--notices` preserves the original machine-readable rows. The first two commands passed in a minimal local copy of `test_vault_restart.py`, `core_alerts.py`, `correlation.py`, `decisions.py`, `events.py`, `guard.py`, `inspection.py`, `intake.py`, `ledger.py`, `mountpolicy.py`, `preservation.py`, `scanner.py` and `vault.py`. That copy needed no launcher binary, installed service or scanner. The third command uses the source launcher and simulated UI objects.

These local measurements do not exercise an installed package, an actual GTK session, managed intake or a missing storage volume. They do not establish power-loss durability. A surviving entry can stay visible on later listings. Inventory observations do not authorize recovery or resolve uncertainty about who changed a file. Preserve the private evidence and consult the recorded activity before manually recovering a known good file.
