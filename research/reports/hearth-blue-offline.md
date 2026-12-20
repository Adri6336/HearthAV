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
