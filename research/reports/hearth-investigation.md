# Investigation and read-only audit journal

## Initial review before changes

On 20 December 2026 the blue team reviewed `81f5e1d`. All 34 existing
audit and investigation checks passed against disposable histories.
Additional checks below use only generated document labels, in-memory
SQLite databases, fake status snapshots, streams, and private temporary
directories. No running service, socket, real history or device is used.
Verification of the activity chain is retained in production. Resource
measurements separate the rendering and query cost from that verification.

| ID | Observation from source | Check and expected result |
| --- | --- | --- |
| I1 | The event list and summary compare the cursor only to the first retained ID. Retention can keep an old approved event while omitting subsequent rows. A pinned upper bound is called a stable list. | Insert records either side of an interior gap. Report gaps within the requested unfiltered ID interval even when a filter hides the next row. Exclude gaps outside that interval. Explain that a bound does not freeze approvals or retention. |
| I2 | Monitor health can report current-looking definitions and protections during a stale heartbeat or scanner reload. A rejected engine label can still contribute a healthy definition result. | Use stale, stopped, loading, on-demand, missing and malformed scanner observations alongside a genuine recent control. Report uncertainty and retain earlier major findings without inventing active coverage. |
| I3 | Investigation joins approval and activity tables unconditionally, despite earlier journals containing only event rows. | Read an event-only journal without writes. Keep available findings, identify unavailable integrity, approvals and response history, and preserve redaction. |
| I4 | Linked actions scan only the normal retention window while the ledger allows delayed trimming. Expired requests are absent from the action vocabulary. | Exercise an early linked action in a longer retained backlog. Include recorded expiration, explain omissions and cap displayed responses. A bounded event window must remain distinguishable from a complete history even with one output group. |
| I5 | A report calls every match a signature. A major trap ranks behind generic matches and a historical message can carry outdated confidence language. | Retain historical and current major alerts with their action guidance. Use current redacted wording, distinguish unresolved rules from signatures and keep arbitrary text out of summaries. |
| I6 | A missing optional health check can prevent export of otherwise readable history. Guard and signature status are conflated with availability in several fields. | Simulate independent status, guard, inventory and shield errors. Show unavailable components individually while keeping trustworthy counters. Do not emit path or free-form backend text. |
| I7 | Every group is fully summarized and receives guidance before the requested output limit is applied. The action loop transfers unrelated rows into Python. | Use ordinary synthetic histories and count expensive callbacks and rows at a small limit. Preserve grouping, ranking, ID linkage and verified evidence while avoiding work on omitted results. |

Synthetic fixtures can establish response shape, ordering and omission
semantics. They cannot establish live scanner health or completeness of a
real system's earlier history.

### Baseline observations for I1–I7

* With retained IDs 1, 3 and 4 and an explicitly recorded retention
  deletion, both list and summary reported no gap while triage found one.
  The MCP instructions described the upper bound as a stable list even
  though another call can observe a different approval or retention set.
* The live, 45-second-old, stopped, reloading, missing database, on-demand
  and invalid-engine fixtures all displayed definitions within the age
  limit. Both stale and stopped cases also reported process monitoring
  enabled. None preserved the typed major trap count of two. A simulated
  I/O exception from any one of guard, shield or inventory aborted the
  complete coverage report.
* The event-only journal raised a missing approvals table error.
  With the recent window set to one, one result and two omitted older
  rows produced a false truncation flag. A recorded response request
  appeared without its retained expiration.
* One ordinary signature ranked before a major trap alert, despite the
  latter's immediate response guidance. The redacted event list repeated
  the historical high-confidence wording.
* With 6,000 distinct document groups and a limit of five, the renderer
  requested 6,000 guidance strings. Nine runs of the grouping function
  alone took a median of 39.98 ms of local process CPU. With 20,501
  consecutive retained activities, one early response and 20,500
  unrelated observations, the linkage function transferred 20,100 rows
  into Python and returned no actions with truncation false.

### Retest of I1–I3 and I6. Additional I4 evidence before repair

The original gap control now agrees across summary, list and triage.
All five protocol variants relay the bounded range and gap. A filtered
empty page advances its cursor to the requested end. A recent signature
worker with current data reports the definition age. A stale or stopped
snapshot, a reload or an invalid engine does not. The last recorded major
count remains available, including after a later non-major event.
Each missing optional service leaves independent health checks and
earlier findings readable. A stale shield has unknown counters.
An event-only history now reports its unknown integrity, response and
approval state without changing the database. A pre-rule-ID journal
with an intact activity chain still verifies.

One further I4 test simulated an interrupted response payload in an
otherwise readable SQLite journal. Verification correctly rejected
the chain, but action decoding also prevented access to the intact major
alert and a following response expiration. Preserve the failed integrity
status, keep readable observations, flag incomplete actions explicitly
and never infer an outcome from a request.

### I4 retest and I8 additional pagination observations before changes

The delayed-retention control now found the early response. Two rows
crossed from SQLite into Python in the linkage step, one containing the
bounds and one containing the linked response. The full chain verification
remains a separate operation. Damaged context preserves the readable
expiration and an explicit warning about both integrity and omissions.

For I8, three ordinary records represented an incomplete signature match,
an incomplete review and a limit. Tracing returned three coverage gaps,
as did the event flags. The summary showed each severity but had no
way to count the two incomplete findings alongside the limit. Count gaps
under the same filters and approval visibility as the summary, without
double counting limits. A cursor beyond the available activity sequence
was reported as unavailable history. Report a cursor error when the
sequence proves that the requested starting point is ahead.

### Additional sequence check and I5–I7 results

Explicitly removing one activity from an in-memory journal left
sequence IDs one and three. The baseline returned a failed integrity
check but no history gap. Preserve both facts by checking the actual
returned sequence against the exclusive cursor.

A mixed alert history now keeps the immediate major alert in the first
slot. A historical description, a new description and an unrelated
future match keep their respective known or unknown IDs without
inventing a signature observation. Original wording remains available
only in the explicit local detail field. On the 6,000-group control,
the revised implementation selected the same five IDs and generated
five guidance strings. The median CPU time of nine calls was 11.56 ms.
This compares the in-memory grouping alone. It excludes reads, full
integrity verification, serialization and any system services.

## Verification and remaining uncertainty

At `467ef8d` the partial match, partial review and limit produced
three coverage gaps in both triage and the filtered summary. The
list returned corresponding flags on all three rows. A limit with
an incomplete suffix counts once. The cursor past the latest activity
returned `cursor_ahead`, and a missing intermediate sequence showed
both the gap and the failed integrity check.

All 94 selected controls passed on Python 3.10.12. The 27 new tests
also passed eight deterministic shuffles in one process, seeds zero
through seven. The descriptor count including the directory listing
itself was four before and after every round of garbage collection.
Those 216 repeated executions check isolation between tests.

From the checkout root, reproduce the combined selection with a private
temporary home and an unprivileged account.

```sh
cd HearthAV
HOME="$(mktemp -d)" PYTHONHASHSEED=0 python3 -B -W error::ResourceWarning - <<'PY'
import os, unittest
from unittest.mock import patch
os.umask(0o077)
import test_decisions
names = ["test_audit", "test_investigation", "test_investigation_compat",
         "test_downloads_mount.DownloadsMount.test_heartbeat_reports_rapid_counters_without_raw_fields",
         "test_deception.LiveTrapAndPackagingTests.test_events_and_notify_send_critical_major_intrusion_alert"]
names += ["test_decisions.Decisions." + name for name in unittest.defaultTestLoader.getTestCaseNames(test_decisions.Decisions)
          if name != "test_real_manual_safe_round_trip"]
names += ["test_security.Activity.test_"+name for name in ("security_and_activity_read_only","approval_edit_cannot_silence",
        "evidence_changed_or_deleted","chain_break_prevents_decisions","retention")]
with patch("guard.local_anchor", return_value=None), patch("voices.play"), patch("audit._downloads_snapshot",return_value=({},{})):
    tests=unittest.defaultTestLoader.loadTestsFromNames(names)
    result=unittest.TextTestRunner().run(tests)
    raise SystemExit(not result.wasSuccessful())
PY
```

**Interpretation.** The monitor report is a bounded self-report.
A current heartbeat does not establish uninterrupted detection. The
last major flag describes a decision, while the major count can retain
earlier emissions. Unknown counters use null. A response linked to an
event says what the journal recorded. It cannot establish current file
or process state. An activity chain may be internally consistent while
earlier records have expired. The ID window, output limit and missing
tables are now indicated separately.

The ordinary histories and simulated outages do not measure live-system
uptime, deployment coverage or resistance to deliberate tampering.
The focused tests do not run a scanner, access the network or use
privileged services. Desktop notifications, independent guard data and
installed health checks are simulated. Packaging and guest checks are
tracked by the integration team.
