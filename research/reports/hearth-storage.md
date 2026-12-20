# Storage failure and recovery journal

Start from `87da0e3` on the isolated blue branch. [SECURITY.md](../../HearthAV/SECURITY.md) asks for a storage-exhaustion control and review of coverage gaps. This study uses private temporary directories, small inert documents, a fake scanner, intercepted services and deterministic I/O exceptions. Do not fill a filesystem, change host configuration or run an installed AV. Test a healthy attempt after removing each fault. Preserve private ownership, exact decisions, journal verification and no-overwrite behavior.

## Hypotheses before changes

| ID | Observation | Test and acceptance |
| --- | --- | --- |
| S1 | Manual scan history opens before the cleanup block. A failed schema initialization or a failed `scan_started` write can leave a connection pending garbage collection. An attempted interruption record may mask the original failure. | Inject failures during initialization, the opening record, the engine and secondary failure logging. Require prompt connection closure even when a caller retains the exception, an unambiguous incomplete outcome and preservation of the first cause. |
| S2 | Manual scan notices are persisted before local display. An I/O exception from that step can enter the file-read error handler. A SQLite error can abort the display entirely. The final summary also precedes the completion record. | Inject storage errors after an inert finding and at the completion record. Keep all non-suppressed positive observations visible to the local operator, never fabricate persistence, return failure on uncertain history and keep verified approvals effective. Compare healthy, interrupted and recovered attempts. |
| S3 | Quarantine metadata identity is captured only after a successful JSON flush. If writing fails, the empty-item cleanup may leave a fragment of private metadata behind. | Fail before and during the metadata write, at flush or sync, at preparation and before rename. The original bytes and mode must survive. Retire only the operation's own unchanged metadata when there is no payload. Preserve an unrelated replacement. |
| S4 | A durable preparation precedes the move. Journal cancellation and post-move records can still fail during storage exhaustion. | Simulate failures before and after each move. Verify the visible warning, original identity and contents or a recoverable private copy, proof availability, no overwritten destination, healthy retry where appropriate, and journal integrity. Preserve a partial-move warning if secondary logging also fails. |

This extends the post-move and directory-identity checks in [the first blue review](hearth-blue.md). It does not claim crash atomicity across the filesystem and SQLite. Treat shell output and durable history as separate observations.

## Baseline at 87da0e3

For each of nine controls, create a new private home and one five-byte inert document. Capture CLI output locally. Use the real SQLite writer with a deterministic exception on the selected ledger operation and retain connection references to distinguish explicit cleanup from later garbage collection.

| Case | Result before changes |
| --- | --- |
| Healthy synthetic match | The CLI displayed the warning and final count, returned 1, closed history and left the document unchanged. |
| SQLite-full during schema creation or `scan_started` | Both calls failed. Both connection objects still accepted queries after the function returned. |
| SQLite-full on a detection | The event transaction failed and the local warning was absent. |
| ENOSPC on only the first detection write | The scan returned 2 and printed a summary. The already observed match disappeared, replaced by the storage exception treated as a file read error. |
| Engine interruption plus failure to write `scan_interrupted` | Only the secondary database-full exception reached the caller. |
| SQLite-full on `scan_completed` | The normal summary appeared before the failure. The final record was absent. |
| ENOSPC after a metadata prefix | The source survived. One partial `info.json` remained without a proof or payload. |
| ENOSPC before rename and SQLite-full recording cancellation | The source survived. One preparation proof remained without its metadata, and the secondary exception masked the move error. |

The same five bytes remained at the original location in all nine controls. These are recoverability and reporting defects, with no demonstrated loss of the original file. Verify post-move errors separately. When a committed preparation cannot be safely cancelled, prefer retaining its evidence to discarding one half of it.
