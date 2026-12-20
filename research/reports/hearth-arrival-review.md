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
