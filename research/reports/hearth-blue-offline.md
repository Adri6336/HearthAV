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
