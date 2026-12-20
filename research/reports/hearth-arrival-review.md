# Live file arrivals across routine monitor transitions

## Questions and scope before fixture execution

20 December 2026. Begin at `bcb1aac7c82b4d0178eb9e678bceb16facef7880`.
The [user guide](../../HearthAV/README.md) describes queued arrivals
during definition loading, a fresh walk on reload and the distinction
between a watched folder and every file on the computer. The
[early review guide](../../HearthAV/FAST-DETECTION.md) says queued
edits of one path can share a slot. The [portable guide](../../HearthAV/PORTABLE.md)
describes one regular scanner with a conditional second check alongside
a slow first check. Keep these service contracts, user settings, study
measurements and authority separate.

Use only simulated time, fixed replies, private generated notes, fake
watches, inert settings and private test histories. Do not run a real
service, scan real files, inspect host processes, use a real signature
database or call a desktop, network or response service. No indicators
or active content are needed. Exercise the production queue and
lifecycle methods in isolation. Do not claim a detection rate or a
bound on real scheduling latency from these fixtures.

* A1. During a normal definition replacement, account for each queued
  path and final note revision. Distinguish accepted arrivals during
  loading from an earlier completed check with the old definitions.
  Verify the next healthy generation schedules appropriate work.
* A2. For ordinary edits on one or several notes compare queued paths,
  active checks, rescans, returned inspections, errors and retained
  rows. Sharing pending work is normal. Later work on the same path
  must survive an earlier check finishing. Avoid redundant checks only
  when the same stable result is available.
* A3. For an ordinary root replacement and watch recovery, observe
  pending work, gap counters and the boundary between a replacement
  walk, live file processing and an actually drained queue. No lost
  document may be reported as checked.
* A4. For orderly stops and interrupted fake scanner checks, compare
  pending and completed work with the final private status and durable
  monitor history. A failed or cancelled inspection is not a returned
  verdict. Preserve independent earlier observations and errors.
  Never report unvisited or interrupted work as a successful check.
  Compare a subsequent clean session independently.

Existing tests already exercise polling intervals, channel retirement,
worker startup and shutdown, queue ownership, root replacement, early
hint coalescing and failed journal writes. Focus on cross-stage
behavior under ordinary transitions and the evidence left behind.
Record any concrete discrepancy here before product changes.

## What the fixtures showed before changes

* A1 and A2 passed. In one serial worker run the first generation
  checked the existing letter, the second generation observed both
  the final edit of an agenda accepted while loading and the original
  letter after the cache reset. Two edits during loading occupied
  one pending slot. In a separate monitor loop, a definition change
  itself scheduled the second walk. Each version of the letter and
  the live receipt had one check. Three saves with two signals each
  then one later edit during a check of another fixture produced two
  checks and retained the latest stamp. No secondary channel, scanner
  process or real watch was required.
* A3 passed. Simulated movement of an empty watched folder produced
  one logged error, one recorded gap and a delayed replacement. A
  private note in the recreated folder stayed pending after the new
  enumeration. The second drain record appeared after that note had
  a result. Checked files, enumeration and watch health remain distinct.
* A4a failed. For five accepted paths, a clean result and a partial
  review with a limit both returned. One open failed, another
  inspection stopped after an earlier review, and one path remained
  queued. The stopped status showed `checked=3`, `unknown=3`,
  `pending=1`, two reviews, one limit and two errors. The same inflated
  checked counter feeds desktop “files checked” and CLI “checks”.
  The manual path counts the open error separately. Retain two
  returned inspections including the partial one, count one
  `unchecked` and one `interrupted`, retain the three unknowns,
  preserve the queued item, and keep both earlier findings, the limit
  and both errors. Keep vanished files in their existing category.
* A4b failed. The stop Activity entry exported no numeric fields.
  Another successful session over the same five notes replaced status
  with five checked. The first session's queue and totals could no
  longer be reconstructed from the stop record or current status.
  The earlier warning and error events survived. Add bounded numeric
  counts to the existing stop row after the normal producer joins.
  Include the remaining regular queue, whether enumeration was underway
  and the watch error count. Compare export, stored counts and final
  private status. Preserve the current row frequency, existing reader
  validation, interrupted evidence and failure handling.

### Timing interpretation

After the second scheduled walk finished at simulated second 16,
the monitor saw the regular queue empty at 19. A later live-only
arrival gave one pending at 22, then zero pending and a third checked
note at 25. The status value `last_drained` remained at 19. The Activity
stream held exactly one `queue_drained` per scheduled pass. The
earlier pass could reach zero pending during the loading phase as
soon as the prior engine's check had ended. A drain represents an
empty queue observation for that pass. It does not establish a current
engine, successful verdicts for all paths, or the time of every later
live-only completion. The CLI label “Last queue completion” and
[Activity guide](../../HearthAV/AUDIT.md) omit that distinction.
Keep the existing checkpoint schedule and clarify the wording in
integration. There is no basis for a per-arrival database write.

An independent mixed pass over five scheduled documents confirmed A4a
in a live status snapshot before stop. A returned clean note and one
partial note, two failed opens (`PermissionError` and `ValueError`)
and a disappeared note yielded four checked, three unknown, two errors
and one vanished. The expected two checked and two unchecked failed
before the fix. The ordered stop case also failed when it expected a
separate interruption count. No changes to severity, alert evidence,
readiness criteria, file selection or worker replacement are indicated.

Two further A4b controls used the supported batch of 50 with 51
notes and a separate root move during an empty session. At stop the
first reported 50 pending, an unfinished enumeration and zero
returned checks. The last note remained outside the known queue.
The second reported zero pending and one watch error. Both stopped
Activity rows again had no numeric fields. Retain these independent
facts as an aggregate after the existing bounded joins. A stop is a
snapshot. A producer still retiring after its join deadline can record
later evidence. The final snapshot cannot count files never enumerated.

## Changes, retest and interpretation

The controls in `d3daaaf` pin down ordinary reload, edits, watch
recovery and the existing scheduled checkpoint behavior. In
`1ffa626` the monitor separates inspections returning a result
(including a partial one) from failed opens and worker interruptions.
An interruption increments its three related counters together. The
existing unknown counter spans both failed work and incomplete returned
results. Do not add unknowns to checked or infer successful verdicts by
subtracting the two. One path may have several actual inspections.

Commit `596f872` keeps a numeric snapshot in the existing
`monitor_stopped` entry after bounded joins. Every new stop records
`checked` including zero, `pending` for regular queued or active work,
`enumerating` as a 0 or 1 flag, and `watch_errors` for the current
pass. Other inspection counters remain sparse. Earlier stop entries
lacking the snapshot have unknown totals. No file names, contents,
scope expansion or per-arrival ledger writes were added. The new
fields do not include an early-review queue count. That secondary
queue can overlap regular work.

The new suite passed 10/10. From the repository root, run
`python3 -IBS -W error::ResourceWarning HearthAV/test_arrival_review.py -v`.
The five-path orderly stop now has two returned results, one failed
open, one interrupted check, one pending item and three unknowns. Both
review observations, one limit and both errors remain in the private
history. A fresh run returned five results with zero pending and left
the previous stop totals intact. The separate scheduled pass returned
two, failed to open two, recorded one disappeared file and kept the
three unknowns. Three stop snapshot comparisons failed before
`596f872` and passed after it. A fourth control records an interruption
during a simulated join before sampling counts.

An isolated repeat also passed 34 related checks covering queue
ownership, worker retirement, session failures and startup, definition
polling, learning and cached inspections. Those checks additionally
substituted private watches, headroom, status delivery and startup
sources. No actual services, network, worker binary, desktop, process
sampling or notification delivery were involved.

As an interoperability check, the `events.load` and `ledger.page`
reader functions from `259828d` were loaded beside the current code
in private fixtures. All five stopped snapshots from the four stop
controls yielded identical status objects and identical verified
Activity pages with both readers. Stop JSON body sizes were 134, 134,
135, 172 and 207 bytes versus 77 for the earlier policy-only body,
well within the existing 8192-byte bound. This comparison covers local
reader formats. It cannot establish full installation downgrade
behavior, thread ordering on a real kernel, delivery latency, recovery
from an ungraceful process termination, or effective malware coverage.

### Disposable guest follow-up

1. In a fresh private watched folder, save ordinary notes during a
   controlled local definition replacement. Check that the new
   generation and a later scheduled checkpoint appear.
2. Repeat ordinary edits, then recreate an empty monitored folder and
   add an inert note. Check the transient watch error and the later
   completed pass. Verify counters rather than requiring one check for
   every write signal.
3. Stop gracefully during an ordinary queued walk. Compare final
   status with the retained Activity counters, restart, and confirm
   that the fresh walk and earlier snapshot coexist. Treat a producer
   exceeding the bounded join as a possible source of later evidence.
