# Manual scan evidence and Activity consistency

## Protocol before running controls

20 December 2026. Start at `bb5197d79c5bd357423603a4b27f63e4edc94980`.
Use private temporary homes with fresh local event history and small
plain meeting notes. No real engine, display, service, monitor, live
notifications or external requests. Substitute fixed replies and
standard per-file errors. All warnings are synthetic. The question
is whether the product reports what it observed when only some of
the requested work completed.

The [documented exit codes](../../HearthAV/README.md) provide the
oracle. Expect 0 for a completed scan with no remaining warnings, 1
for a completed scan with warnings, 2 for no regular files, any
coverage gap or failure. A warning and a gap must both survive when
they occur together. A file that could not even be opened cannot be
reported as checked. A partial inspection can carry useful evidence.
Count files separately from observations, requests, stored rows and
groups. A repeated row may be deduplicated within a day. History
and reports cover retained events across scans, so use a separate
journal per case and compare only like quantities.

* R1. Compare Quick scan with explicit targets using reachable files,
  a read denial, a directory access failure, a review, a limit, a
  worker error and a mixed warning with incomplete coverage. Include
  a clean control and zero work. Check both orders where relevant.
  Record the process exit, final summary, counted attempts and the
  completion or interruption record.
* R2. Feed the same output to the actual desktop result methods with
  inert widgets. Check that a known warning remains visible with an
  incomplete outcome, that Activity is reachable for logged problems
  and that failure advice survives. Distinguish no input from known
  access or storage errors. Include a worker interruption after a
  warning and a partial result within a single file.
* R3. Compare retained rows, default audit summaries, per-event
  guidance, triage and the private redacted text report with the
  known fixtures. Check omission of private paths, raw event text
  and identifiers from the text export as documented. Check repeated
  scans separately. Preserve all evidence, severity, decisions and
  authority. Do not infer detection rates from fixed replies.
* R4. Check that the recorded Quick scan selection and the inspected
  folders agree when a normal folder preference changes during setup.
  Keep the documented optional folder behavior. Explicit paths are
  the caller's choices.

## First observations at bb5197d

The initial matrix used 19 scenarios twice, once with explicit paths
and once as the Quick scan selection. Each run invoked the CLI entry
point in-process, used the real traversal of generated paths with a
fixed directory failure where applicable, captured the merged output,
and passed it to the desktop reader and completion handler with inert
widgets. Read back the local Activity ledger, audit summary, triage and
written report. All 38 exits matched the expected 0, 1 or 2. Audit
and triage retained the same levels and gap counts. The history was
consistent and the exported report excluded all fixture path, digest
and raw scanner markers. A missing optional root was skipped as
documented. Limits, errors and mixed findings on a returned inspection
correctly selected an incomplete result.

* **R1a.** A single read denial reported one file checked even though
  inspection never opened it. One success plus a denial reported two.
  The counters were updated before inspection. An interrupted worker
  also advanced the checked counter before returning any result.
  Separate returned inspections, partial results and unsuccessful
  attempts in the final counts. An error or limit returned by a real
  inspection can carry useful evidence and is a partial result.
* **R1b.** Worker failure on the first file, following a review, or
  following a signature yielded exit 2 and a recorded interruption.
  The affected file had no failure row. With an earlier review on the
  same file the export showed one review and zero gaps. Record a fixed
  manual inspection failure for the stopped file alongside prior
  observations. Preserve the original exception, exit and interruption
  record. Report the storage failure as well if persistence fails.
* **R2.** Both inaccessible-directory cases and the explicit missing
  target hid the Activity button despite a saved error. Their last
  line was the same as an empty folder's. All eight worker-interruption
  runs lost the Activity shortcut. Six also had a warning the desktop
  never mentioned. Keep the terminal diagnostic and the warning, even
  if only some evidence was saved. Leave genuinely empty scans distinct.
* **R3.** One partial ClamAV review and its accompanying error were
  correctly represented by two gap-bearing rows. The export described
  them as two incomplete checks. The Activity selection, direct event
  advice and group advice gave ordinary review guidance without saying
  that this check was incomplete. In a second fixture a review and
  independent limit shared one file. Its representative had no gap
  flag and its group advice omitted the separate gap. Keep all row
  counts and individual classifications intact, label their units,
  and distinguish a group's gaps from its representative's.
* **R4.** A deterministic folder selection update between setup and
  scanning returned a first list with a clean note and a second list
  with a review note. The ledger bound the first selection, but the
  actual inspection used only the second and returned 1. Resolve Quick
  scan roots once and reuse that selection for both records and work.
  Do not change explicit targets, optional absent roots or the rules
  about which folders are eligible.

Keep complete scans, actionable evidence, exact decisions, low-memory
messages and ordinary cancellation behavior as comparison controls.
The study deliberately excludes the engine's own policy, desktop
rendering and installation behavior.

The expanded regression matrix adds reverse orders, a five-file mix
and independent controls for repeat merging and a completion-record
failure. With the latter, a synthetic match was stored before the
completion record failed. The desktop retained the storage advice but
lost the warning and Activity shortcut. The fix must retain both kinds
of information and avoid implying every finding reached disk. The
seven methods include 40 completed-path and eight interrupted-path
comparisons plus the focused checks. Running the new assertions on
the baseline produced 41 failed subcases, including assertions about
separate file counters to add. Several subcases exercise the
same underlying issues.

## Corrections on the review branch

* `58558c4` freezes the selected Quick scan roots once. The same paths
  enter the recorded scope and the walk. Optional roots remain optional.
  Explicit requests keep their own selection and home-scan notice.
* `c23a321` counts a file as checked when the inspection returns. The
  `partial` count is a subset of `checked`. It increments once per file
  returning an incomplete result, even with multiple gap-bearing
  findings. `unchecked` counts enumerated files whose inspection raised
  an access or validation error. Folder errors are separate error
  findings. Their unenumerated contents have no known file count.
  `interrupted` counts the file active when the worker stopped.
  Preserve the terminal error and `scan_interrupted` record. Add one
  fixed `coverage.engine` error to local Activity for that file and
  retain any preceding evidence without attaching an actionable digest
  to the interrupted inspection.
* `9da023b` retains two flags while the desktop reads CLI output. These
  identify earlier warnings and gaps without buffering paths or raw
  reports. Keep the actual diagnostic, direct users to saved findings
  after an interruption and distinguish empty selections from known
  access failures. An unrecorded warning remains visible in the completion
  message even if Activity could not save it.
* `3cde487` explains incomplete warnings in Activity, the event lookup,
  the timeline and redacted export. If a separate row in the same group
  has a gap, the group guidance identifies it without changing the
  representative's own coverage flag. Summaries distinguish retained
  findings from unique file checks. Alert identity, approval scope,
  severity and scan policy are unchanged.

## Validation at ac230d1

The ten standard methods in
[test_evidence_review.py](../../HearthAV/test_evidence_review.py)
passed. They exercised 56 scan commands including 40 completed-path
comparisons, eight interruption comparisons and focused selection,
repeat, guidance and storage controls. Four additional desktop-only
inputs covered low memory and cancellation. In a worker interruption
on the third of four requested notes, only two results returned. The
third file had a failure row and the fourth was never inspected. A
completion record was never fabricated. When recording the warning
itself failed, the desktop retained the warning and the storage
diagnostic. The event journal correctly had zero saved findings.

The optional crossed comparison used all ordered pairs from eight
fixed outcomes. The outcomes were clean, read denied, inaccessible
folder, review, signature, scanner error, limit, and partial review
with an accompanying scanner error. Each pair used a fresh history
for each of two modes. The 64 pairs yielded 128 CLI executions,
desktop completions and redacted reports. These are deterministic
contract checks. They share fixtures and do not estimate a rate.

| Crossed comparison | Observed |
| --- | ---: |
| Requested input positions | 256 |
| Returned file results | 192 |
| Partial file results, included above | 96 |
| Enumerated files denied on open | 32 |
| Inaccessible directory inputs | 32 |
| Retained findings | 256 |
| Findings carrying incomplete coverage | 192 |
| Exit 0, complete with no warnings | 2 |
| Exit 1, complete with warnings | 16 |
| Exit 2, incomplete | 110 |
| Warnings alongside gaps, included in exit 2 | 62 |

All 64 pairs agreed between modes on file counts, finding counts, exit
codes, guidance and the Activity shortcut. All 62 mixed outcomes kept
the warning, incomplete status and Activity access. History verification
passed. The report retained event IDs for local follow-up and did not
expose fixture paths, raw scanner markers or content IDs. Duplicate
merging was checked separately on the same two files in the same
history. A second scan still counted its own findings while the stored
row count stayed at two.

Ten existing focused checks also passed. These covered three scanner
adapter cases, six manual history failure cases and one audit summary
case. Service, memory, anchor and host status inputs were replaced
with inert values. No GUI was displayed, no native engine was loaded
and actual threat detection was outside this study.

To replay the new controls, use an ordinary unprivileged account
in the checkout. The second command selects the longer comparison.

```sh
python3 -IBS -W error::ResourceWarning HearthAV/test_evidence_review.py -v
python3 -IBS -W error::ResourceWarning HearthAV/test_evidence_review.py Evidence.ordered_pairs -v
```

These fixtures check the desktop's actual result methods with in-memory
widgets. They do not verify GTK layout, the timing of a real process
exit, desktop notifications or persistence during a power loss.
A saved report covers available history across sessions. It cannot
reconstruct unvisited paths or recover observations that failed to
reach storage. Quick scan fixes its root selection at the start. Folder
contents may still change during a scan.
