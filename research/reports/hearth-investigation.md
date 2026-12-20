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
