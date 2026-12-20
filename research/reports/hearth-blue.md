# HearthAV response, recovery and local data journal

Baseline `259828d`, 20 December 2026, Pop!_OS 22.04 x86-64. The following
tests use temporary home directories, synthetic detections and inert file
contents. Process selection and signals are simulated. A separate watchdog
startup check passes a real, unarmed descriptor to the helper. None of these
checks authorize a live action or characterize malicious software.

## 1. Process response

### Observations before changes

| ID | Priority | Hypothesis and observation | Acceptance test |
| --- | --- | --- | --- |
| B1 | High | The [brief pause](../../HearthAV/PROTECTION.md#when-hearthav-can-act) should end after about five seconds. The baseline queue test instead observed a stop with no resume, a disarmed rescue helper and a `pause_retained` record. Both warm and cold paths call that queue by default. The handler also offered an unused termination option without a corresponding user choice. | Exercise the queue with fake process descriptors. A successful move and a pause-only job must resume the selected images. A failed move must resume without waiting. On resume errors keep the helper armed, attempt the remaining resumes and avoid claiming success. No path may deliberately retain or terminate an application. |
| B2 | High | The [daily verifier contract](../../HearthAV/DAILY-HASH.md) limits narrow cold scans to quarantine with pausing disabled. A baseline test explicitly allowed a daily verifier with both options enabled and failed if a full worker started. | Require full independent verification whenever pausing is enabled. Exercise both daily verifier families and confirm that the optimization still runs for quarantine alone. A partial independent scan must have no authority to act. |

The baseline assertions for B1 and B2 passed, demonstrating the undesired
behavior. Both checks used simulated workers and disposable files. No real
application was interrupted.

### First retest and independent-check follow-up

The 187 baseline tests in the groups listed below passed. The revised B1
tests then failed three of four checks on that source. The pause-only and
combined success paths omitted the resume. Simulated failure of the first
resume in a pair also returned success. The failed-move control passed.
After restoring the bounded pause, all 72 tests in `test_response`,
`test_warm_response` and `test_investigation` passed. Every existing process
identity check remains in place. The tests mock application signals, timing
and target selection. They cannot guarantee scheduling or rescue on a stalled
machine.

[Earlier H17 research](../RESEARCH_REPORT.md) treated continued suspension as
the objective. The shipping desktop offers only a brief pause and does not
offer recovery from an indefinite suspension. The source now honors the
desktop contract. **A running application can continue after its file moves.**
Brief pause and file quarantine cannot establish prevention of execution. The
earlier simulated H17 result does not describe the revised responder.

| ID | Priority | Further observations before changes | Acceptance test |
| --- | --- | --- | --- |
| B3 | High | With a recent heartbeat, both warm and cold managed-desktop verifiers moved temporary bytes during the loading phase and with an absent phase. The same fixture moved during monitoring and stayed put after stop. | Require `Monitoring` before relying on the engine and again before authorization. Reject missing, unknown, stopped and loading phases. Keep positive warm and cold controls. |
| B4 | High | Setting the verifier definition timestamp to zero just after the initial age check still allowed a move. A simulated independent response containing both the expected match and a review with the documented incomplete suffix also moved the file. The current scanner usually emits a separate error with that suffix. The responder should apply the same completeness test independently. | Recheck definition freshness at authorization using the common predicate. Refuse all incomplete independent findings, including suffix-only uncertainty. Retain narrow-to-full fallback when eligible. |
| B5 | Validation | The [response benchmark](../../benchmarks/response_timing.py) omits the HearthShell build inputs, assumes a group-writable download is always refused, produces a heartbeat with no phase and omits `quarantine_prepared` from both ledger assertions. The temporary-file probe emitted five automatic records including preparation. | Stage all required sources, use the documented world-writable refusal control, produce a realistic phase and require both preparation and final commit. Test in an ordinary user's disposable home. |

### Verification and timing

For B2 and B4, 91 tests in the response, cold response, warm response, daily
hash and daily pattern groups passed. The two narrow verifier families remain
eligible when only automatic quarantine is enabled. With pausing enabled both
now used the full worker. Injected expiry during either authorization left
the file in place and no payload in the vault. A partial narrow result needed
a full second opinion. A partial full scan prevented both automatic actions.

For B3, only the monitoring control moved the file in a paired experiment with
an absent phase, loading, monitoring and stopped states, repeated for both
warm and cold responders. Transitions during the scan also prevented a move.
The response, cold, warm, verifier status and relay wakeup groups passed
93 tests. These totals overlap.

For B5 the original benchmark stopped before measurement because its builder
could not find `build-hearthshell.sh`. The corrected benchmark built against
local ClamAV 1.5.5, daily 28216, 3,628,218 signatures and Landlock ABI 10.
With an inert EICAR marker in a private home and pausing disabled, one
sequential full-engine confirmation took 12,482.07 ms from confirmed finding
to completion. The initial full load occurred before that interval. The warm
job became ready in 14,344.16 ms and took 149.19, 147.95, 160.05, 153.42 and
194.09 ms for five confirmations. Both modes confirmed separate worker
processes, matching bytes and inode, private permissions, two authorizations
per file and all five automatic journal entries. The guard and monitor
heartbeat are fixtures. These are direct responder timings on a shared host,
before the storage changes below. They exclude discovery and desktop
scheduling.

## 2. Quarantine and data preservation

### Observations before changes

After the rename, inject one local change immediately after applying the
permissions, in a temporary home containing a single file with the bytes
`inert`. Perform each experiment separately with the vault as the destination
and as the source. A no-change control succeeded in both directions.

| ID | Priority | Observation | Acceptance test |
| --- | --- | --- | --- |
| B6 | High | A competing save that replaced the moved file, a content edit, a second hard link or an unexpected mode change all returned success in both directions. The restore retired the proof in each case. | Confirm the moved object at its recorded location and check stable attributes including permissions, size, modification time, owner and links after synchronization. Retain the existing proof on uncertainty. Never undo a move by overwriting a new file. |
| B7 | High | Changing the metadata contents or replacing the record directory after the move returned success in both directions. Restore cleanup removed the new metadata. Isolation could report success for an empty replacement record. | Verify the same private metadata and directory before committing. Clean up only the metadata used by this operation. Leave contested files and replacement directories untouched. |
| B8 | Medium | A simulated final SQLite failure after successful isolation raised only the storage exception. The file had left its original path. The reverse operation already warned about partial completion. | Tell the caller when the file moved before journal failure. Retain the prepared proof and test a manual restore after recovery. |
| B9 | Validation | The historical managed guest control calls `response.timed_pause`, absent from this checkout. | Update the guest-only fixture to exercise the current rescue interface for its dedicated test child. Keep live process actions out of the host test run. |

### Retest of file moves

The B6 suite repeated each of the four changes after the last parent
synchronization, in each direction. All eight originally returned success.
The revised code rejected each and retained the proof. B7 also checks an
identical copy with a new inode, a change during the final commit, a cancelled
preparation and shared or non-private records. New contents remain untouched.
The final isolation and failure records both failed in the B8 test. The user
received a partial-move warning and the prepared proof allowed a later
manual restore with the original bytes.

The vault, response, mount policy, managed intake, metadata-change and ordinary
quarantine groups passed 80 tests. The broader run initially caught two
managed timer fixtures missing the monitoring phase. Their positive controls
now report monitoring. A separate reload control left the file in place.

The checks compare identity and file attributes without repeating another
whole-file read in the journal writer transaction. They cannot detect every
concurrent edit, especially one that preserves size and modification time.
The no-overwrite rename, filesystem synchronization and database commit are
separate operations. A failed check can leave a moved file, a retained proof
or metadata needing manual review. No power-loss guarantee follows.

## 3. Decisions and persistence

### Observations before changes

| ID | Priority | Observation | Acceptance test |
| --- | --- | --- | --- |
| B10 | High | Approve a synthetic match and either make the temporary history non-private or replace it with a copy. Before the next integrity poll, the old connection still hid the match, suppressed a repeat and reported success on undo. The next full poll reported `history_replaced`. | Check live history identity for each approval-dependent operation. Show the finding, allow repeated alerts and reject a desktop write when the identity check fails. Keep the established checkpoint and policy checks. |
| B11 | Medium | In a separate WAL connection simulate an interrupted approval update immediately after the policy check. Both the activity list and open-match indicator hid the only match for one call. The next call showed the match and verification detected `approval_mismatch`. | Verify policy and query rows in one reader snapshot per call. Neither read may apply unverified approvals committed between the two steps. Normal committed decisions must be visible on a subsequent call. |

### Retest and workload hypothesis

All five new B10–B11 tests failed on the original decision path. With the
identity recheck, both changed histories returned the match and emitted a
repeat. Undo was refused. An identity change during the write rolled back the
approval, history and activity transaction. Both concurrent reads returned the
match and the next verification still detected the interrupted update. The
control history continued suppressing its explicitly approved match. All 82
decision, policy, audit, investigation and selected resilience tests passed.

| ID | Priority | Observation | Acceptance test |
| --- | --- | --- | --- |
| B12 | Efficiency | A synthetic journal with 5,000 different pathnames and 20,000 activities spent 44.44 and 48.31 ms of CPU per 128 duplicate detections, versus 5.61 ms with a temporary path and time index. Full verification took 268–271 ms and a shared canonical JSON encoder took 232 ms. An earlier exploratory run was discarded because a rule mismatch inserted new events instead of duplicates. | Repeat the measurements using a fixed corpus with an assertion that no duplicate was inserted. Include elapsed CPU for insertion and full verification, database size and an independent compatibility check for the existing digest encoding. Keep every verification pass and the exact-match comparisons. |

### B12 paired result

The [workload](../benchmarks/audit_history.py) opens an empty temporary
journal under an ordinary user. It records 5,000 distinct synthetic review
rows and fills the activity window to 20,000. Each run times seven groups of
128 exact repeats, seven complete integrity checks and seven groups of 100
fresh findings with retention active. It checks the unchanged event and
activity counts after repeats and the retained count and final ID after new
findings. The measurement uses process CPU time and excludes idle waiting,
disk wait and other processes. No application files are opened by the
synthetic detections.

[Six runs](../benchmarks/hearth-blue-history.json) alternated source versions
in the order A B B A A B. A is `85d9889` and B is `1cf4735`. Each run used
a new database, Python 3.10.12 and SQLite 3.37.2. The median in each of the
first three rows covers 21 observations per version. The last covers only
three. These repeated measurements on one shared machine have correlated
loads. They do not predict total scanner CPU or battery life.

| Operation | A median CPU ms | B median CPU ms |
| --- | ---: | ---: |
| 128 duplicate detections | 44.008 | 4.574 |
| 100 new detections including retention | 104.165 | 28.906 |
| Verify the full journal | 274.817 | 235.182 |
| Insert the initial 5,000 detections in one transaction | 272.191 | 260.847 |

The extra path and time index took 323,584 additional database bytes in
this fixture, from 7,147,520 to 7,471,104 bytes. Longer paths can cost more.
There is no material conclusion about the first insertion batch. The separate
exploratory substitutions suggest most of the repeat benefit comes from the
index and the verification benefit from reusing the JSON encoder settings.
No digest, authority or verification outcome is cached. The compatibility
and migration checks passed as part of 84 tests.

Reproduce from the repository root on two trusted source exports. Use the
same benchmark script with `python3 -IB research/benchmarks/audit_history.py
--source /path/to/export/HearthAV`.

## 4. Backup and persistence follow-up

### Observations before changes

| ID | Priority | Observation | Acceptance test |
| --- | --- | --- | --- |
| B13 | High | During snapshot creation and recovery, simulated mode drift before readback or during the final sync still returned `verified=true`, `complete=true` for a public 0755 directory. Replacing the child during the parent sync also returned both flags for an empty directory. A fresh verification rejected all six results. Ordinary controls in both directions passed. | Recheck private mode, owner and directory identity after synchronizing both child and parent. Verify the returned path still names the checked snapshot. Retain old copies on failure. |
| B14 | Low | A small boundary test reduced the manifest limit to 119 bytes. The writer accepted 120 bytes because only rows counted toward the limit. A subsequent reader would reject the excess. | Include the header in the byte budget and stop before writing an oversized manifest. Accept the exact limit. |
| B15 | Medium | With a simulated ignored permission update, state initialization completed at 0755 although it promises 0700. | Check the private mode and identity of the state directory and the created history file before use. Fail closed on ignored permissions. |
| B16 | Medium | The low-level writer accepted an oversized synthetic activity. Its next full verification reported `chain_break`. Current callers normally supply much smaller metadata. | Apply the reader's 8,192-character body limit before appending. Retain the previous verifiable journal on rejection and accept an exact-boundary record. |

The B13–B14 cases failed eight times in the pre-change unit run, including
a replaced ancestor during a separate verification. All 19 preservation tests
then passed. In a second, unprivileged round trip the only substitution was
the home location, which pointed to generated data under `/tmp`. The ordinary
trusted-parent check correctly refused the sandbox's remapped root owner.
With normal host ownership, a copy to a private tmpfs directory under
`/dev/shm` and a return to a fresh private review folder on the first
filesystem preserved five files and 3,145,762 bytes with zero gaps. Original
and recovered digests matched, all returned files were 0600 and a revised
source document remained untouched. This tests two filesystems on one host,
without simulating removable-drive failure or physical media.

| ID | Priority | Observation | Acceptance test |
| --- | --- | --- | --- |
| B17 | Medium | A trace of a preference change showed no file or parent synchronization before the journal recorded the settings. A failed replacement or commit can leave the file and recorded consent out of agreement. | Request persistence of the temporary file before replacement, then its directory before the final record. Reject the action on either failure. Never add these synchronous writes to transient heartbeat updates. |
| B18 | Low | Deliberately failing JSON serialization of a temporary status update left one extra file in the state directory. | Retire only the writer's own unpublished file after a failed save. Preserve a concurrent replacement. |

All three B15–B16 controls failed on the original state path and passed after
the checks. The extended 69-test run included profile, policy, vault,
activity and hardening cases. The 8,192-character body round-tripped and
one extra character rolled back without changing the verified head.

All three B17–B18 regressions also failed on the original save path.
After correction a successful preference update issued file sync, directory
sync and then `preferences_saved`. Two transient heartbeat writes issued
neither sync. A failed file sync left the existing settings and verified head
alone. A failed directory sync left a detectable settings mismatch and
the monitor used alert-only defaults. A failed JSON write left no extra file,
while a concurrent replacement remained intact. Policy, verifier, response,
platform, managed intake, activity and adaptive checks passed 164 tests.
A filesystem and SQLite still do not provide a single shared commit point.

### B19. Cross-interface parity after B10

**High.** After checking B10 in the GUI, repeat the test across all three
decision interfaces. Change the temporary state directory to 0755 during
the decision write, leaving the main file itself private. Desktop, CLI and
MCP all committed the mark, suppressed the next alert and reported valid
history. The CLI and MCP check path privacy on open but had no identity
recheck inside the transaction. Require the same active journal and private
parent on all three paths. A change before commit must roll back and the
open desktop must continue showing the match while privacy is unverified.

Five of the six B19 controls failed on the preceding implementation. All six
passed after sharing the history check. All three writers refused the change
and left zero approvals and one visible event. A repeat alerted, the open
history failed its check and privacy restoration alone did not enable
suppression until full verification passed. The wider 95-test run passed.

### B9 control and response timing after the storage changes

The [guest test](../../HearthAV/vm/race.py) now checks the separate rescue
helper with one self-stopping child. It leaves the pipe open and waits for
the current 30-second deadline. The host tests exercised the timer and the
guest control with simulated process actions and a simulated clock. All 80
response tests passed. The revised guest test has yet to run inside a VM.
The older six-second guest result applies to the earlier implementation.

In a second isolated benchmark on the revised storage path, ClamAV 1.5.5
had already advanced to daily 28217. One cold response took 13,247.26 ms
including a 12,795.72 ms independent load. The warm worker became ready
in 17,104.56 ms and five confirmations took 230.90, 167.62, 220.09, 249.21
and 208.58 ms. Both benchmarks verified expected permissions, content,
worker identities and history. The host was shared and the daily version
changed, so differences between the two benchmark occasions cannot be
attributed to a particular change. The combined source suite passed
338 tests before the additional experiments below.

### Further observations before changes

| ID | Priority | Observation | Acceptance test |
| --- | --- | --- | --- |
| B20 | Medium | Set the private state directory to 0755 after checking the independent policy pin, before returning its result. A first open-match check, recent list or repeated observation still hid the synthetic match. A second call showed it. | Recheck history on completion of the policy check. Every first call should show the match while history lacks privacy. |
| B21 | High | Make that same change during the final preference, quarantine or restore record. All three operations still committed and reported success. The next integrity check failed. Restore removed the proof. Changing privacy during the separate preparation commit left an unused proof behind with no payload. | Recheck the private history before committing changes. Do not approve a new preference on uncertainty. Roll back uncommitted preparation. After a move warn about partial completion and retain proof and metadata for review. |

All three first B20 observations showed the match on retest and no repeat
was suppressed. B21 refused the settings change, rejected preparation
without creating a proof and rolled back both simulated completion records.
After each move the caller received a partial-operation warning. The
prepared item could be manually restored, and metadata survived the
uncertain restore. The policy and vault selections passed 41 and 83 tests
respectively.

### B22. Recheck before a side effect as well as after it

**High.** Move the same directory-permission change earlier. A settings
snapshot returned valid with automatic quarantine enabled when permissions
changed during the JSON read. The next verification failed. In separate
tests after B21, changing permissions just before isolation or during the
last restore metadata read still moved the file. Both then reported partial
failure. A synthetic pause-only queue entry reached two mocked signal calls
and committed its claim when the change occurred during `pause_requested`.
With quarantine enabled the same pair of simulated calls occurred and the
file moved because the new log opening repaired directory permissions.
No real process was affected.

Require a fresh private history at the end of the settings snapshot,
at the queue claim and immediately before the first process or file action.
The original location must retain the file on refusal. Keep recovery
records when journal identity is uncertain. Test interruption with both
pause options and prove the successful controls still work.

The restored B22 snapshot control now returns an invalid history and no
settings. The legacy migration test left no new binding behind. Before each
move the revised control kept the original file location. If a preparation
was already committed, both proof and metadata remained available together
for review. A restore could proceed once privacy and history were
reverified. The settings and move selections passed 64 and 85 tests.

A second queue check changed privacy during `response_requested` on a new
file. It returned request ID 2 and committed a second row while the next
integrity check failed. Reject that request and preserve the original
queue and head. A request alone cannot authorize a move.

The final B22 queue controls issued zero mock process calls and zero moves,
kept the original row unclaimed and rejected the second request without
changing the journal head. All 139 tests in the focused selection and
349 in the combined selection passed.

## 5. Filesystem compatibility

### Observations before changes

| ID | Priority | Observation | Acceptance test |
| --- | --- | --- | --- |
| B23 | Medium | Simulate a C library without `renameat2` on a disposable home. Isolation, restore and the response queue all raised an uncaught `AttributeError`. The queue missed its skip record. Repair of an existing synthetic policy also raised that exception after staging. | Refuse cleanly when the symbol is missing, before staging policy or attempting a combined pause. Keep originals and existing recovery evidence. A queued response must record the refusal. Continue failing closed if the kernel or filesystem reports lack of support. |
| B24 | Medium | Start synthetic policy preparation or repair with no policy in place. Create an empty directory at that name during the staging sync. Both operations replaced the newly created directory. Repair switched from initial publication to exchange after its parent checks. | When originally absent, use a no-overwrite rename and refuse a new destination. Exchange only an existing, checked directory. Refuse changed identity and leave the replacement alone. Keep the existing positive exchange test. |

The managed tests substitute every service invocation, probe and privileged
path. Only empty or synthetic files under temporary directories participate.
These are capability and error-handling probes on one machine. They do not
imply that a particular distribution lacks the native API.

### B23 and B24 results

An unavailable symbol now causes a controlled refusal in isolation,
restore and managed policy publication. The interrupted queue produced
one skip record. A combined action made no simulated process calls, left
the file in place and reported a skipped pause. Manual restore succeeded
after native support returned. Simulated errors from the native call
(`ENOSYS`, `EOPNOTSUPP`, `EINVAL`) did not cause a replacing fallback.

Four of the original six new policy controls failed before correction.
All six then passed, as did a seventh case for a filesystem refusing
the required flags. A directory created during staging retained its inode
and contents on both initial setup and repair. Exchange of a replaced
directory was refused. The ordinary exchange control preserved the old
tree. The focused groups passed 91 vault and related tests and 30 managed
tests. Existence of a library function cannot guarantee kernel or
filesystem support for its flags.

## 6. Reproduction and limits

The combined run at `ea05a23` passed **382 tests** in 60.795 seconds.
The baseline selection was the first eleven groups through
`test_mountpolicy`. Run from a trusted checkout as an ordinary user in
a disposable environment with the project dependencies. The wrapper
below also uses a fresh temporary home.

```sh
python3 -IB - <<'PY'
import os
import subprocess
import sys
import tempfile

groups = """
test_response test_vault_safety test_warm_response test_cold_response
test_intake test_preservation test_decisions test_policy
test_security.Activity test_investigation test_mountpolicy
test_daily_hash test_daily_pattern test_platform test_verifier_status
test_relay_wakeup test_adaptive test_adaptive_immunity test_behavior_immunity
test_audit test_hardening
test_resilience.Resilience.test_live_history_replacement
test_resilience.Resilience.test_concurrent_change_during_reader_verification_rechecked
test_resilience.Resilience.test_untrusted_checkpoint_never_hides_approved_evidence
tests.Case.test_quarantine test_managed
""".split()
with tempfile.TemporaryDirectory() as home:
    subprocess.run([sys.executable, "-B", "-W", "error::ResourceWarning",
                    "-m", "unittest", *groups], cwd="HearthAV", check=True,
                   env={**os.environ, "HOME": home})
PY
```

The following two response runs build native workers in a temporary
directory and write the harmless EICAR test marker there. Use a disposable
host where this control is appropriate. The optional `--headers` argument
accepts the path to the trusted unpacked development headers matching the
installed ClamAV. The history run is independent of the native scanner.

```sh
python3 -IB research/benchmarks/audit_history.py
python3 -IB benchmarks/response_timing.py --run
python3 -IB benchmarks/response_timing.py --run --warm
```

A fresh history run on the final source gave seven-sample medians of
4.311 ms CPU per 128 duplicates, 29.433 ms per 100 new findings and
246.078 ms for full verification. The database still used 7,471,104 bytes.
The final isolated response tests again passed using daily 28217. The cold
confirmation took 12,766.43 ms, including 12,341.10 ms for the independent
load. Warm readiness took 12,678.34 ms. Five warm confirmations took
206.88, 219.13, 196.33, 161.32 and 162.63 ms, for a median of 196.33 ms.
The combined unit run overlapped part of this benchmark. The guarded
response begins only after a finding, so none of these times are a bound
on detection or prevention.

These checks reduce specific, repeatable failures. A user with continued
control of the same account can still change local state. Rechecking a
path and acting on it are separate operations. Contested moves can require
manual reconciliation of the file, metadata and journal. No simulated
control demonstrates protection against an advanced adversary, real
distribution coverage, live guest recovery or durability under abrupt
power loss. No installed service or signed release artifact was modified.
