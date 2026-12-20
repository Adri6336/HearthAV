# Desktop relay continuity and evidence journal

Initial review of `e060d69` on `codex/hearth-blue`. This study exercises the independent notification relay using private temporary homes, inert events, synthetic status and guard reports, fixed time, and intercepted desktop, voice and response calls. It does not measure desktop server delivery, live scanner performance or successful remediation. All outcomes below are hypotheses until reproduced.

## R1. History replacement and cursor continuity

`notify.tick` passes unspecialized numeric progress from `relay.json` into both response and alert paths. `notify.findings` returns when the last event number equals that cursor and raises an error if it is lower. `response.request` uses the event ID as its queue ID. Reopening the same history should preserve both numbers. Creating a different private history after recovery can reuse them. Expect an unseen match to be skipped in one case and a persistent unavailable warning in the other, even if the new history is readable. Check longer histories too. Preserve service incident watermarks, avoid treating a prior worker acknowledgement as acknowledgement for a different history, avoid dispatch from unverified status, and never let a failed desktop send consume new findings.

## R2. Legacy records, decisions and new activity

Both SQL branches in `findings` refer to approvals and safety keys unconditionally, including when approvals are disabled. The pre-decision events table has neither. A known historical major message with no rule ID is also downgraded to a generic file warning. Test an original table, a migrated NULL rule, a newer stable ID with changed wording, and a nonmatching label. Only exact registered legacy messages can stand in for absent IDs. Respect explicit IDs. Read a single consistent snapshot, keep the output generic and bounded, and keep verified approvals independent of activity reporting when verification is unavailable. Ensure simultaneous ordinary activity and failed delivery are picked up on the next pass.

## R3. Independent guard and monitor warnings

A temporary guard interruption can overwrite a delivered incident time with zero. The first-checkpoint grace period exits the entire alarm routine before checking unrelated system changes. Check restoration of an existing incident, new incidents, first-checkpoint grace on either side of 25 seconds, and independent evidence during startup. Only defer a specific expected startup condition. Keep delivered timestamps monotonic across incomplete reports and retry failed sends.

## R4. Persistence on interrupted publication

The relay writes a named cursor and renames it with no cleanup on an I/O error. Simulate a failed publication and verify preservation of the previous private cursor, cleanup of the unpublished file, and retry on the next healthy pass. Cursor writes remain cache updates. A crash can lead to duplicate announcements. No exactly-once delivery claim is justified.

### R2 baseline

Seven new isolated tests on `e060d69` produced two assertion failures and two SQLite errors (both settings of the approval flag). Both original-table queries failed with `no such table: approvals`. A migrated record with a NULL ID and the exact historical major text yielded "Possible threat". A similar but noncanonical message on the original table yielded "Detection history unavailable". A verified decision, independent unverified view, explicit ID precedence, the missing-history warning and recovery, a failed send and a new commit during the retry behaved as expected. The first post-undo control repeated the identical file version inside the writer's one-day deduplication window. The corrected control changes that version to test a genuinely new observation.

### R2–R4 checks and outcome

`05bd8c6` returns four aggregate values from a range of unread IDs, recognizes exact registered legacy major text for ID-less matches, and omits approval filtering when unavailable or unverified. All seven new checks and seven existing relay controls passed. The aggregate bounds the Python result size. Reading the unread range still takes work proportional to its length.

Before `37d01a7` all three startup controls failed. The first poll suppressed three unrelated warnings. A separate report with older critical times caused already delivered lower-priority notifications to repeat. A missing guard report followed by restoration replayed the prior incident. The three controls and prior 14 checks passed after preserving delivered times and deferring only the expected checkpoint warning.

Before `614b038` an injected cursor rename failure left a private temporary file behind. The prior cursor survived. Cleanup now checks the temporary inode. The interrupted-publication control passed, including a repeated announcement after the write failure, then an idle poll without a third announcement. The cursor remains a replaceable cache.

### R1 baseline

The same-history reopen control passed, including absence of idle cursor rewrites. Four other controls failed on `614b038`. Reusing the prior high ID silently skipped a match, a shorter history produced an unavailable warning, and a longer replacement surfaced only a newer low-priority review despite an earlier unseen match. Legacy numeric progress with no history identity skipped the retained set entirely. On migration reconsider unresolved retained alerts in one clearly labeled summary, keep ambiguous old response progress, and scope future alert and response progress independently.

### R1 simulated response lifecycle

On `c8d39b3`, 26 alert checks including same-history reopen and replacement controls passed. Three additional response controls use a temporary queue with synthetic IDs, mocked launch and verification functions, and anonymous pipe bytes for a delayed acknowledgement. No worker, desktop action or file response runs. A reused request after a new collector obtained current consent and readiness still produced zero wakeups. A successful acknowledgement from the previous collector advanced the new offset to ID 1. A claimed or absent request correctly produced no new wakeup and must continue to do so. Bind subsequent request progress and warm worker ownership independently of alert delivery. Preserve numeric progress on ambiguous migrations, retain the worker's own complete verification, and require a current unclaimed row, user opt-in and independent readiness before reconsidering a replaced history.

### R5. First startup and unavailable-worker transitions

The initial handoff fix in `d01af4b` passed 39 isolated checks. Review then found an assumption inherited from `test_relay_wakeup`. Its status-only fixture expected a worker launch without a database, a queue entry or a recorded opt-in. `response.run` and `response.warm` open a writable event log, which can create a missing history. `test_warm_response.Relay` also modeled managed login without a private state directory. Give both fixtures their own temporary state, retain existing readiness, verification and launch assertions, and distinguish idle preload from acting on a request.

Check a first startup without history, an unavailable queue, current opt-in for either eligible action, a valid queued request after upgrade, and disappearance of the history or expiry of the heartbeat while a worker is active. A missing history must not cause a launch or a new history. A request hint is insufficient without a current unclaimed row. The verifier retains all authority checks and its own exact evidence and freshness requirements. No activity text or paths may enter the private wakeup pipe.

### R5 outcome and R6 earlier worker outcomes

Prior to `831b1f9`, three new controls failed. A first-start hint triggered a mock launch without a history or queue, and an acknowledgement while the file was absent advanced progress. The stale heartbeat and newer legacy request controls passed. `831b1f9` requires a private history for idle preload, an eligible opt-in and a pending unclaimed match before a wakeup. The two older fixtures now have private synthetic state. All 44 focused checks passed.

Review of worker outcomes identified a separate distinction. An old warm acknowledgement must leave the current queue untouched, but the operator should still see whether that earlier review finished. The cold path currently presents a previous job's completion as though it concerned the active history. Preserve earlier outcomes in a clearly labeled summary without current success claims, original event details or acknowledgement of a different history. Test success and incomplete outcomes with fake launches and local anonymous pipes.

### R6 verification and resource control plan

The cold earlier-completion control and both earlier warm outcomes failed before `615b0e8`. The unchanged-history label passed. All 62 selected checks passed afterward. The set includes all relay lifecycle, relay wakeup and mocked warm relay cases plus related guard, audio, platform, policy, status, and event checks. Repeat in three fixed random orders to assess state isolation.

For a bounded local resource comparison, run the original `findings` from `e060d69` and the current relay against the same private SQLite table with 5,000 ordinary synthetic reviews. Use the registered rule vocabulary, no approvals, intercepted sends and an idle re-read. Both revisions must emit one generic review then stay quiet, and a concurrent insert must appear on the following poll. Compare paired warm full-range and idle reads in alternating order. Report medians and Python allocation peaks separately. These results describe this local fixture only. The SQLite query still visits unread rows. Native SQLite memory, D-Bus delivery, scanner performance and host-wide resource consumption are outside this measurement.

### First paired run and counterfactuals

All three random orders passed (seeds 1201, 1207 and 1223, 186 test executions). The paired backlog control used Python 3.10, SQLite 3.37.2, a private WAL table, 48 fixed advisory IDs, three warmups, 41 alternating pairs per workload and seven independent `tracemalloc` runs per workload. Both versions delivered exactly one advisory, stayed quiet on reread and delivered a finding inserted during a mock send on the next poll.

| Read | Median before | Median at 615b0e8 | Median Python peak before | Median Python peak at 615b0e8 |
| --- | ---: | ---: | ---: | ---: |
| 5,000 unread | 5.650 ms | 7.401 ms | 18,934 B | 8,600 B |
| Already read | 0.337 ms | 0.403 ms | 4,362 B | 5,682 B |

The four aggregate expressions reduce exposure to arbitrary output size but cost additional processing on full batches. Recheck with a single highest-priority aggregate and a bounded set of notification categories. Require the same delivery semantics for no alerts, reviews, signature matches, explicit trap IDs, legacy exact text, mixed levels, filtered limits and approvals. Keep independent private file checks around every snapshot, including idle reads.

### Final comparison and validation

The two paired candidate runs favored both a single severity rank and a bounded set over four aggregates. In the second run the same 5,000-row read took 2.761 ms on the original relay, 3.580 ms on the four-aggregate version, 2.333 ms on the rank version and 2.391 ms using four named categories. The named categories keep the delivery precedence visible and require no numeric priority mapping. The final implementation at `e9ffebc` asks SQLite for distinct values of a fixed four-way CASE expression.

An independent Python model and the previous aggregate and proposed category queries agreed on the selected notice in all 16,384 comparisons. The permanent `CategoryModel` test additionally compares the complete category set to the model. It covers every subset of ten fixed events across four table layouts, two prior offsets and both verification settings. The examples include exact current and historical text, a similar phrase, explicit current and forward rule IDs, advisory and limit levels, approvals and combinations of these records.

One final paired run used the same alternating workload and timing procedure as above, with `e060d69` and `e9ffebc`. Both versions still delivered an insert concurrent with the mock send on the following poll.

| Read | Original median / p95 | Final median / p95 | Original / final Python peak |
| --- | ---: | ---: | ---: |
| 5,000 unread | 4.182 / 5.273 ms | 3.220 / 4.560 ms | 18,934 / 8,942 B |
| Already read | 0.204 / 0.349 ms | 0.247 / 0.386 ms | 4,362 / 5,682 B |

The p95 here is the 39th of 41 sorted elapsed times. The final fresh read used about half the traced memory on this fixture. Idle polls spent an additional 0.043 ms on the median read, which includes private directory and file identity validation. Absolute timings varied with local conditions. No inference about CPU savings for an entire system follows from these measurements.

To reproduce the workload, keep one SQLite connection open in a private temporary home with WAL enabled. Create events with an integer ID primary key and text level, rule ID, reason and safety key plus empty approvals with an indexed key. Write IDs 1 through 5,000 as reviews with the fixed reason "Fixture review", a per-event key and the ID modulo the sorted unique rule list from `alert_rules.SIGNALS` for file, script, browser, startup, adaptive and process prefixes. Use a mock successful send and non-managed mode. Time `findings` using an empty cursor or an already delivered cursor bound to this database. Alternate the first version measured on successive paired reads. Time with a monotonic high-resolution clock and perform separate Python allocation tracking runs following garbage collection.

The final 63 selected tests passed in normal order and again in all three fixed random orders (189 shuffled executions). A separate isolated `python3 -IB -W error::ResourceWarning HearthAV/test_relay_lifecycle.py` run passed all 31 new tests. The selection includes the entire new file, all of `test_relay_wakeup`, the relay class from `test_warm_response` and related alarm and status controls. No user data, host service, real desktop, live verifier or remediation action was used.

### Limits

A device/inode pair is a local scope for notification progress. It is not a durable database generation identifier or an integrity assertion. Reusing exactly the same inode after deletion, or restoring different content in place, may evade that distinction. A changed device number after remounting can cause a retained summary again. Cursor replacement is atomic but not an exactly-once transport. Delivery can repeat after an interrupted write. Two independent relay processes following the same user concurrently are outside the single-writer test. The model simulates foreground and background activity by interleaving private commits with delivery, and the relay tests only observe requests to the desktop transport. Managed boots and package checks are tracked separately by integration.
