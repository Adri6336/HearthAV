# Offline scan and recovery journal

This continuation of the [blue-team checks](hearth-blue.md) starts from
`51dade6` on 20 December 2026. All three entry points operate on temporary
directories and inert bytes with substituted device, worker, clock and
service interfaces. No disk, mount, host boot setting, installed service or
user report is changed. The initial 27 targeted checks passed. The private
socket-pair test required an ordinary unprivileged process outside the
sandbox because the sandbox denied its local reply.

## 1. Definition age and coverage

### Observations before changes

| ID | Impact | Observation | Acceptance test |
| --- | --- | --- | --- |
| O1 | High | Hold the wall clock at 2,000,000,000 seconds. The startup and Rescue scans recorded zero gaps at exactly 259,200 seconds of definition age. Standalone recovery recorded one. All three accepted 3,600 seconds of future skew and rejected 3,601. Starting one second below the age limit and adding two seconds during inspection led all three to report zero gaps. | Match live scanner policy at entry and completion. Record exactly one definition warning at or beyond the age limit or above the skew allowance. Keep findings. A missing or invalid scanner greeting cannot produce a clean scan. |
| O2 | Medium | An empty regular file in an otherwise empty synthetic volume produced zero submissions and zero gaps in standalone recovery. Startup and Rescue each reported one gap. | Require a warning for each selected volume without a completed nonempty file, including a second volume after a successful first. |
| O3 | Medium | Return a synthetic match carrying the documented incomplete suffix. All three modes retained one match while reporting zero gaps and complete coverage. A review with that suffix was already handled. | Report a gap alongside incomplete matches and reviews. Count explicit errors and limits once and retain the finding. |

The definition clock test used a successful single-file reply for each
mode. A second experiment changed only the completion time, a third
changed the input to an empty file and a fourth changed only the reply.
The initial and final clocks refer to the scan itself. Viewing a historical
report later must not apply today's wall clock to yesterday's scan.

Five of 21 O1 clock controls failed on the old source, comprising both
boundary failures and three mid-scan expirations. All passed after
correction, including the controls where a future clock moved into range
and an initial warning still had to survive. Each retained its synthetic
match. All 15 missing or invalid timestamp greetings were refused before
the simulated mount. The empty volume, second-volume and incomplete
finding controls also passed.

## 2. Interrupted files and worker cleanup

### Observations before changes

| ID | Impact | Observation | Acceptance test |
| --- | --- | --- | --- |
| O4 | Medium | Refuse one file descriptor duplication with a simulated descriptor shortage. The single-worker scan recorded one gap, lost its idle channel and failed on the second file with an empty minimum rather than checking it. | Keep the channel available after a local pin failure. A later healthy file must still return its result. |
| O5 | High | Stop with two checks active. One worker had closed and another had a valid simulated match. Delivering the closed channel first lost the good result. Reversing the order preserved it. Neither order recorded the failed file as a coverage gap. | Keep valid in-flight evidence independent of reply order. Record worker gaps by file. Preserve absolute deadlines, stop new submissions after failure and release every outstanding descriptor. |
| O6 | Medium | During simulated cancellation, the standalone worker context observed a normal close instead of the exception. Its early cleanup path was unreachable once the scan started. | Pass the actual exception into worker teardown and close workers before releasing the fake volume. Preserve the successful exit path. |
| O7 | High | A simulated signature worker read error erased a prior static review and allowed the process to continue. A stopped signature worker raised before delivering any evidence for the file. The control returned the review. | Return the earlier observation with an explicit gap before retiring the broken worker. Never reuse a failed worker. Preserve normal replies. |
| O8 | High | A simulated failed volume release left a benign marker under Rescue's temporary directory. Recursive automatic cleanup removed the marker. The standalone recovery code already avoids recursively deleting that directory. | Remove only an empty placeholder. Do not traverse residual content on a failed release. Keep the failure visible and retain the original error. |

No real device was involved in O8. This tests the cleanup strategy with
a populated temporary folder. It does not demonstrate that an actual
read-only filesystem allowed a deletion.

The five O4–O5 regressions originally failed, including an expired
worker and an unavailable selector. On retest both ready orders returned
one match and one named gap, and every retained descriptor was closed.
The shortage fixture reused the still-idle worker for its second file.
An unavailable selector returned two gaps after one attempt. All 37
selected checks passed.

Repeating O8 across the other modes revealed that startup and standalone
recovery preserved the marker but replaced the simulated release error with
a generic nonempty-directory error. Keep the original release failure in
all three modes. An unexpected nonempty folder after an otherwise
successful release must still prevent a successful report.

On the O6–O8 retest, the worker observed cancellation and closed before the
simulated release. All three modes kept the residual control file and the
original error when release failed. Residual content after an apparently
successful release blocked completion. Both worker failure types delivered
the earlier static review with an explicit signature gap and then returned
nonzero. A broken transport did not retry with a contradictory verdict.
All 43 selected tests passed.

**Standalone limitation at O8, revisited in O15–O16 below.** The standalone CLI treats worker protocol,
transport and teardown failures as fatal. It cannot guarantee a usable
partial JSON document on these paths. The startup and Rescue interfaces
have a partial-result format. A worker can now return its earlier
observations to those interfaces before retiring.

## 3. Report transport and presentation

### Observations before changes

| ID | Impact | Observation | Acceptance test |
| --- | --- | --- | --- |
| O9 | High | Four synthetic reports each produced a no-warning headline. One had an unaccounted regular file, one double-counted an empty file, one supplied Landlock ABI 1 and one supplied an empty engine name. Startup already rejects both invalid engine greetings. | Require possible counts for all reports and account for every regular file in a complete gap-free scan. Apply the startup engine constraints when validating a report. Keep partial reports and their findings displayable. |
| O10 | Medium | A failed partial report with a review showed only “partial results.” A zero-submission result showed only “Incomplete coverage.” | Identify partial reviews, matches and zero inspected files in the summary. Do not hide an existing positive match. |
| O11 | High | A simulated short pipe write to Rescue delivered only nine bytes and zero complete messages. An invalid return also replaced the last validated report in memory before decoding failed. | Finish every byte or report a transport error. Retain the earlier report until validation succeeds. |
| O12 | Medium | A same-length edit during a private record read was accepted. A simulated I/O error on the returning OS caused two stores and one cleanup, replacing the last result with a skipped attempt. | Reject changed input. Preserve the prior report and pending receipt on a transient I/O failure. Keep the documented skipped attempt for absent or invalid returns. |

The O9–O12 retest rejected every inconsistent report, retained a valid
report containing empty files and showed reviews or threats with the
partial status. The zero-checked headline remained incomplete. A pipe
limited to nine bytes per write delivered one full 478-byte message.
Stopped writes and invalid replacements left no claimed delivery.
The returning OS performed zero stores and zero cleanups on a read error.
A second read succeeded and collection then completed. Missing returns
still produced a skipped attempt. The 52 selected checks passed.

### O13. Private export before changes

**High.** Simulate the desktop file chooser and use only generated JSON.
The no-change control saved the selected report with mode 0600. A mocked
filesystem applying 0644 still received the contents and the UI reported
a private save. A competing file replacement during synchronization and
a refresh while the chooser was open both produced a success message for
different bytes. A failed file sync reported an error but left the output
name occupied.

Bind the export to the report visible when the user opened the chooser.
Verify owner-only permissions before any sensitive write, confirm the
final file and exact data before success, reject an existing name and
preserve any competing replacement. A failed save must not strand an
unchanged temporary copy under the selected name.

The O13 retest passed all ten desktop export checks. Failed synchronization
freed the selected name for retry, a simulated public file received no
report data, and a replacement stayed intact without a success message.
Changing the displayed result while the chooser was open still exported
the originally selected report. All 62 selected controls passed.

### O14. Interrupted collection receipt before changes

**High.** In a simulated returning OS, allow a report with one positive
match to reach the user's private file, then interrupt the separate system
receipt update. The first call kept the file and deferred cleanup.
On retry with a missing transient return, the user file changed from
complete with one match to skipped with no match. Repeating with an
invalid transient return produced the same loss.

When a fallback would publish a skipped result, preserve a previously
saved result for that same request. Retain supported partial evidence.
A missing, invalid or unrelated prior report must still yield a skipped
attempt. An interrupted read must leave both records available for retry.
Use only the system receipt to control cleanup. Never copy a user's
existing file into the system receipt.

Before O14 was fixed, two simulated read interruptions and four receipt
retries failed their assertions. Afterward a missing or invalid transient
return kept the same positive result in both complete and partial scans.
An interrupted private read deferred collection. The same request had to
match the correct startup or Rescue origin. Unrelated histories still
yielded a skipped attempt. No fields from the private report entered the
system receipt.

## Verification and limits

At `2a17760`, Python 3.10.12 passed all 66 selected tests. The 39 new
cases also passed 20 shuffled orders in a single interpreter using seeds
0 through 19. The descriptor count in `/proc/self/fd` was four before
and after each round of garbage collection, including the descriptor
used to list that directory. Those 780 executions test repeatability
and cleanup. They are not 780 independent threat samples.

Reproduce the selected checks from the checkout with an unprivileged
account that can use a local Unix socket pair.

```sh
cd HearthAV
HOME="$(mktemp -d)" python3 -B -W error::ResourceWarning -m unittest \
  test_offline_safety \
  test_alloy.Reports \
  test_alloy.Startup.test_import_on_next_boot_only_and_cleanup_after_save \
  test_offline_parallel.Workers \
  test_offline_parallel.Reference \
  test_recovery.OfflineVolume.test_pinned_regular_files_only_and_metadata \
  test_recovery.OfflineVolume.test_protected_digest_for_an_unremarkable_file \
  test_recovery.OfflineVolume.test_cleanup_stops_worker_before_unmount \
  test_recovery.OfflineVolume.test_invalid_reports_and_bounds \
  test_recovery.OfflineVolume.test_worker_protocol_and_static_detection \
  test_recovery.OfflineVolume.test_priority_queues_resist_archive_and_gap_floods \
  test_recovery.OfflineVolume.test_oversize_file_not_double_counted_in_gaps \
  test_recovery.OfflineVolume.test_rfc8259_safe_path_sanitization \
  test_rescue.Entry.test_failed_or_stopped_is_not_complete \
  test_rescue.Entry.test_never_dispatch_unknown_drive_or_invalid_lv
```

The fixtures substitute clocks, mounts, launchers, workers, GTK and the
Rescue return operation. No hardware or boot settings changed. The
controls do not establish real device compatibility, power-loss durability,
directory integrity between successive observations or detection rates
against new threats. Commands involving actual boots, mounts, encryption
or installed services were outside this run. Image and distribution
testing are tracked separately.

## 5. Standalone interruption follow-up at 7b547e1

### O15. Retain valid earlier work after a fatal stop

**High.** The standalone `recovery.session` builds its report only after traversal, worker teardown, volume release and the final cancellation check all succeed. The CLI currently treats any later error as grounds to discard all output. The worker already checks packet shape and bounds before handing its reply to `Walk.complete`, which rechecks the pinned file before accepting it. Test whether a subsequent ordinary worker interruption, invalid reply, cancellation, budget stop or failed cleanup can lose an earlier accepted match, review, count or protected record.

Acceptance requires a fatal exit even with earlier positives, an unambiguous failed or cancelled status, an incomplete flag and a coverage note, a bounded summary of accepted evidence, and a digest of the exact emitted JSON after teardown. Never present a stopped scan as complete, trust a rejected or unfinished reply, disclose arbitrary exception text in the report, or promote device-selection data to a coverage claim. A startup failure or no accepted file should still have no success report. Preserve the successful CLI schema, indicator and coverage exit codes, original exception for direct callers, worker teardown ordering, reference limits and the distinction from startup and Rescue records. Use inert temporary files, mocked device and worker interfaces and memory streams only. No actual mount, elevated launch, host device, installed service or user report is involved.

### O16. Output delivery under interruption

**High.** The CLI issues one unchecked binary write, flushes it and reports the SHA-256 of the intended byte string. Simulate short writes, zero progress and failed flushes, including after a partial scan. Announce the existing independent digest only when every byte is delivered and flushed. Retry successful short writes without quadratic copies or a stalled loop. Never append a second JSON document or retry from the first byte after failure. Preserve existing redirection and the operator's responsibility to save to a new private destination. A standalone digest checks consistency. It cannot authenticate a recovery system.

### O15–O16 baseline

The report-emission lines from `recovery.main` were exercised separately from the privileged setup in a temporary two-file fixture. The normal control returned the internal findings code 3, wrote 1,019 bytes and announced one digest. An ordinary failure on reply two, cancellation after the first reply, and a teardown failure after both replies each raised `ValueError`, wrote zero bytes and announced no digest. In the short-write control the receiver accepted nine bytes, and in the stalled control it accepted zero bytes. Both returned the same internal result as the healthy two-finding control and announced a digest despite incomplete delivery. The outer launcher maps code 3 to 1, and other failures to 2. This test calls neither launcher nor a privileged command.

### O15–O16 outcome

\`363c375\` checks every binary write count, advances a view of one encoded record and flushes the output before announcing a digest. Short writes finish the same bytes, with no suffix retry after an error. A stalled or invalid write, interrupted delivery or failed flush cannot produce a delivery claim. A stop during ordinary output suppresses a success announcement.

\`0c78aec\` opts the standalone CLI into retaining earlier results on ordinary fatal failures. Direct calls to \`session(args)\` continue to raise the original exception. Worker teardown, the final age check, descriptor closure and simulated release run before publication. If a validated file reply was accepted and the summary counts remain consistent, the output retains the earlier accepted records with \`partial\` and \`incomplete\` set to true, status \`failed\` or \`cancelled\`, a fixed explanation and a gap. A cleanup failure can supersede a cancellation. The helper returns 2 even with a positive match. A fatal stop with no accepted reply, an invalid greeting or inconsistent detail counts yields no usable report. A successful traversal keeps its original fields, return codes and one-document transport.

The two-volume controls used five inert bytes in each ordinary file and simulated every device call, worker startup and packet transfer. A rejected second packet never contributed an indicator or digest. Earlier matches, reviews and the synthetic protected record survived the transport and cleanup failures. A test with 257 accepted replies and three indicator types per reply retained all counts and at most 256 entries per category. A stale definition warning during teardown survived alongside the fatal note. The original files remained unchanged. The request-bound decoder rejected the standalone document as expected. Rescue and desktop readers and their request checks are unchanged. \`220b3f6\` explains the separate formats and exit codes in the recovery guide.

Python 3.10.12 passed 21 new cases and all 87 selected checks together. To repeat the selection, add \`test_recovery_partial\` to the earlier 66-case command. The local socket-pair test again required an unprivileged run outside the sandbox because its local send was blocked. The 21 new cases and 39 prior safety tests also passed 20 shuffled orders with seeds 0–19 in one process. All 1,200 executions left the descriptor count at four before and after each round, including the descriptor used to list the process's own descriptors.

**Remaining limits.** External redirection is still the operator's responsibility. Use a new private destination with no-clobber enabled. A valid JSON document and matching separately recorded digest protect against accidental truncation or later alteration. They do not authenticate the host or prove completion. A hard stop, power loss, inaccessible output or an interruption before any accepted reply may yield no usable report. No real device, mount, privileged launcher or installed recovery image was exercised in this follow-up.
