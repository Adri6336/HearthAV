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
separate file counters to add. Those are repeated observations of the
same issues, not 41 distinct defects.
