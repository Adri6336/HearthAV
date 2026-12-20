# Integrated lifecycle review

Start with `bb5197d79c5bd357423603a4b27f63e4edc94980` in the independent `codex/hearth-lifecycle-review` checkout. This follows [the storage review](hearth-storage.md) and [the notification relay review](hearth-relay.md). Use ordinary private temporary documents and synthetic clocks, failures, workers and notifications. Do not run an external scanner, access an actual desktop, use services, send signals, load native filters or exert resource pressure.

## Questions and acceptance criteria before reproduction

| ID | Observed code path | Proposed control and required behavior |
| --- | --- | --- |
| L1 | A retiring helper sets the loading phase before it exits. The primary can break out of its loop while a helper still finishes, with both engine information and the current phase available to readers. | Hold the helper on a deterministic barrier and retire the primary, once on a changed database and once on a worker failure. While retirement is known, previous engine data must not report current protection. Manual startup must use the existing loading threshold. Preserve late helper evidence, exclusive queue ownership, safe join order and correct generation changes on restart. |
| L2 | Session setup, including both worker starts, precedes the monitor cleanup block. The final status write follows the final activity record. The service entry point drains desktop senders. | Interrupt normal setup, stop and final journal publication independently. Shut down any workers actually started, release watchers and private history when no producer remains, keep the first failure visible and attempt an explicit stopped report when storage permits. Never overwrite an unloaded model or join an unstarted thread. Verify a subsequent healthy session with the same private history. |
| L3 | The direct background notification sender guards audio failures. The relay and several desktop state transitions call the same audio helper before completing their visual work. | Deny creation of only the optional sound thread. The relay must retain visual delivery, respect send failure and release state correctly. Keep preview completion and user-visible scan results available without audio. Confirm an unchanged healthy path with fakes. |
| L4 | The manual CLI already retains positive evidence across a failed history write. The desktop reader records the last output line, which can be an interruption or storage diagnostic. | Replay the real CLI with an inert synthetic finding and failed history, plus benign, cancelled and memory-deferred controls. Do not present lost evidence as a clean or ordinary failure. Preserve explicit cancellation, low-memory guidance and honest uncertainty about saved history. Limit retained state and avoid exposing paths or contents in notifications. |

Existing tests cover normal sender cooldowns, cancellation of owned scan sockets, helper failures, successful shutdown of idle windows and low-memory thresholds. This pass focuses on the transitions between those operations. Reproduce or reject each hypothesis before editing the relevant product code. Do not alter detection criteria, memory thresholds, approval authority or update cadence.

## L1 reproduced on the integrated baseline

The helper claimed the second synthetic file while the first remained with the primary. A barrier held the helper after the primary reached its join, with one item still counted in progress. After either a changed definition stamp or a primary worker interruption, the retained report still said `Monitoring`. Both `Monitor.engine_running` and the relay treated that report as current. A manual check with synthetic headroom of 1,536 MiB was admitted. All three pre-fix controls, including the cancellation variation, failed the phase assertion. The helper's prior observation and ownership survived when allowed to finish. Set the existing loading phase before joining or closing the retiring engine and notify the status publisher without changing the existing elapsed-time deadlines, headroom thresholds or actual queue claims.

L1 result in `82b5a07`. The serial adapter also showed `Monitoring` inside the old engine's close callback before correction. After correction all four transition tests and 28 neighboring queue, definition and channel tests passed. The first channel run encountered a sandbox restriction when the fixture reconstructed a private Unix socket descriptor. The rerun used the same local socket pairs and fake scanner with external commands, network connections and process signals blocked. No definitions, launch or memory policy changed.

## L2 pre-fix measurements

Five deterministic session controls failed. When the early-review thread could not start after the primary had registered its stop callback, shutdown never signaled the primary. The fixture released it separately. When the first journal entry failed, the monitor did not reach cleanup. When the stop entry failed, the old nonzero-PID snapshot remained in the private state directory. A second failure at that point replaced an injected startup exception. A normal service return drained delivery threads but a retained reference still accepted queries on its history connection.

Acquire the monitor's watcher only after the other constructor work has succeeded. Pair each accepted session start with an attempted stop entry, release any started workers before saving the model, and always try the stopped status if writable. Preserve the primary error and a chained shutdown failure. Use the existing bounded joins and leave a surviving producer its connection. A failed watch recreation also leaves a reference to the old, closed watcher in the shutdown path. Verify repeated close with mocked descriptor operations and ensure the numeric descriptor is handed back only once, even when the first close raises.

L2 intermediate controls passed. The primary worker was released after a simulated second-thread startup failure. A missing startup snapshot no longer allocated the watcher before failing. A stop record failure left a writable status channel saying `Stopped` with PID 0. With neither channel writable, the primary error remained outward-facing with both final failures preserved in its exception chain. A quiet service return closed its private log, while a simulated late producer retained a usable connection.

A separate cancellation control recorded both worker starts and one call to the trap initializer after a stop was already requested. The same happened when stop was requested inside the preferences snapshot. Continue to pair a successfully recorded session with its stop record, but decline further worker or trap starts once cancellation is observed. Keep the existing bounded shutdown for a producer that did start. These are cooperative checks between startup calls and do not guarantee interruption of a blocking call.

L2 completion. Two mocked close cases reached the same descriptor twice before `12b2501`, including an initial close that reported an error. Both reached it once after the change. All five setup stop points reached trap setup before `318f448`. The corrected session tests confirmed no further starts, balanced start and stop entries when both were writable, and a stopped status at every observed cancellation point.

## L3 pre-fix measurements

Deny only creation of the optional audio thread. A runtime error interrupted delivery of a synthetic file warning before the visual sender was invoked. An operating system error immediately after a simulated desktop review acknowledgment made the relay treat that successful review as failed. A failed preview thread also escaped its UI handler. The audio helper already returns no handle when playback is unavailable. Use that same result if a thread cannot start, leaving the existing preview caller responsible for completing its fallback once. Include successful, disabled and failed visual controls. Preserve consent, notification cooldowns, and delivery authority.

L3 result in `09b2cd5`. All 24 focused relay, delivery and audio controls passed. A simulated unavailable visual sender left the notice pending. Its successful retry advanced the cursor and no further popup was attempted. The fake review acknowledgment remained successful. A missing preview player produced one negative completion, while both available and disabled cue cases retained the existing interface.

## L4 pre-fix measurements and controls

Replay the manual CLI in a private directory with one inert document, synthetic engine results and a private SQLite history. Join stdout and stderr as the desktop does. For the cancellation control truncate output at the last finding and supply a simulated negative exit code. No process receives a signal. Pass the same output to the baseline desktop reader and to the parallel review's `read` and `done` methods from `9da023b` in memory.

| Case | Exit | Baseline status | Parallel reader |
| --- | --- | --- | --- |
| Benign | 0 | Checked, no new warning | Same |
| Simulated full history at detection | 2 | Incomplete, warning and Activity absent | Incomplete, warning and Activity present |
| Stop after first observation | −15 | Stopped, warning and Activity absent | Stopped, warning and Activity present |
| Loading monitor, 1,536 MiB headroom | 2 | Deferred with memory guidance, no engine | Same |

The existing reader correction belongs to the parallel work. Keep its interface untouched on this branch.

A separate ordinary startup control denied the Python results thread. That left one simulated scanner launch, the job reference and the cancel button active without a reader to complete the UI. The ordinary scanner launch error already reported failure without leaving a job. Require an available reader before launching either a manual scan or its test. On a denied reader, issue clear retry guidance with no child, no busy UI and no start cue. On a failed scanner launch, wake the waiting reader without forwarding a job. A delayed reader from that failed attempt must not take a later successful job. Keep the existing launch arguments, UI controls, result callback and child ownership in the successful case.

L4 startup result in `2039710`. Both denied-thread controls returned an idle window with retry guidance and zero scanner launches. A scanner launch error released its waiting reader. Running that reader only after a subsequent successful launch delivered exactly one job to the correct reader. All 16 manual startup, notification and sound controls passed. The desktop reader comparison remained unchanged. The parallel review's presentation correction is still needed at integration.

## L2 supplemental setup boundary

The service acquires the watcher during construction and installs two stop callbacks before entering the monitored lifetime. Simulate a failure registering the first or second callback. Require no worker or trap startup, no false started or stopped activity record, a released watcher and log, and no stale active snapshot where the status channel is writable. If final publication also fails, keep the originating setup error visible. Use mocks for all callbacks, watchers and delivery. Do not alter signal dispositions on the host.

Both mocked registration failures released SQLite but skipped the watcher's close and left the earlier status saying `Monitoring`. Neither reached the worker start. A concurrent simulated status write error was never reached. Bring the service-only callback registration under the same startup and teardown protection as the other setup calls. Keep normal direct `run()` sessions free of process-global registration.
