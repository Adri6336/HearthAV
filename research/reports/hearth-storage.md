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

## Verification after S1 through S3 and initial S4

History initialization and rollback passed in `0baadd6`. CLI interruption and completion passed in `767253f`. The failed-detection controls originally printed neither test finding. In `9f45a63` both appeared locally before the next file was opened, successful exact suppressions still applied, the worker interruption retained its cause and no unverified hash accompanied prior partial evidence. Only the existing local terminal receives path and file details. The storage warning and interruption record contain no fixture names, reasons or hashes of the inspected file. A scope digest still identifies the requested scan.

The original file, private metadata checks and retry passed after `752827b`. A failed metadata write retires only an exclusive, still-private record with the same descriptor position, length and expected JSON prefix. An equal-length edit, replacement or failed verification read keeps the metadata untouched. The existing directory and payload checks apply before retirement. This can leave an unverified fragment for review when storage cannot be read safely.

In `ee8cfca` preparation cancellation verifies current history and the exact pending binding. The empty item and metadata are checked around cancellation, then again before deletion. If cancellation fails, retain the proof and metadata together. A double failure before rename preserved ENOSPC, supplied recovery advice and left a verified preparation without a payload. A later independent quarantine and restore succeeded. The retained preparation is not a completed quarantine and is intentionally omitted from the payload list. No automatic garbage collection of abandoned proofs was added.

### Independent SQLite control

Constrain only a fresh private SQLite connection with `PRAGMA max_page_count` set to its existing page count. Use distinct short synthetic observations, cap the loop and reset the connection limit before retrying the failed observation. Require a real SQLite-full error, no active transaction, the exact committed prefix, a valid ledger and a successful retry. This exercises SQLite's own rollback path without creating filesystem pressure. A first run with SQLite 3.37.2 and 4,096-byte pages reached the limit at 14 pages. Three additional observations committed after the initial one. The next write failed, four rows remained, and one retry brought the verified total to five. Counts can vary with page size and schema.

### S4 follow-through on a retry

In a private test at `13e6da0`, fail both `restored` and `restore_failed` after the no-overwrite rename succeeded. The first attempt reported that the file had left quarantine. It restored the original five bytes and mode on the same inode, preserved metadata and a verified proof, and showed no remaining payload in the vault list. A second attempt using the retained ID stopped safely but displayed only the internal missing filename `payload`. The same confusion applies to a prepared ID with no published payload. At the payload-open boundary, preserve ENOENT and explain that the file is unavailable in quarantine. Ask the user to keep it closed and check the original location and local activity. Do not make claims about its whereabouts. Never translate a later missing-file exception from the restore operation itself.

## Final storage results

The missing-file diagnostic in `10f8032` preserves ENOENT at the quarantine-file open boundary. A later missing destination still reports its own exception. If both the final isolation record and its failure log fail, the original inode remains recoverable with its committed preparation. A new document placed at the original path survived a restore attempt. After moving the new document aside, a healthy restore returned the original inode, bytes and mode. A failure to record a restore request left the private copy in place until retry. After publication, failure of the final restore log left the restored document intact and the private proof and metadata available for review.

From the checkout root, run `python3 -IB -W error::ResourceWarning HearthAV/test_storage_reliability.py` as an ordinary desktop user. The 21 tests passed with a temporary home on Python 3.10.12 and SQLite 3.37.2. Two shuffled compatibility runs with seeds 4721 and 9304 each passed 54 tests. These covered the 21 new tests, all 18 in `test_vault_safety.py`, three manual scanner checks in `test_scan_audit.py`, six simulated mount-policy checks and six state, history and preference checks. Their harness blocked external command launches, network connections and process signals, and replaced guard queries and voice output. Open descriptors in the test process numbered four before and after each run, measured after collection. The new direct connection assertions check explicit closure while references remain alive.

Repeat the page-limit control at different SQLite page sizes by setting `PRAGMA page_size` and running `VACUUM` on a new empty private history before opening the event log. Each independent run at the table sizes preserved the exact committed prefix, exited the failed transaction, verified history and then added the retried observation once.

| Page size in bytes | Rows after failure | Rows after retry |
| ---: | ---: | ---: |
| 512 | 1 | 2 |
| 1,024 | 1 | 2 |
| 4,096 | 4 | 5 |
| 16,384 | 15 | 16 |
| 65,536 | 59 | 60 |

Private quarantine metadata also round-tripped an inert filename containing UTF-8 and an undecodable byte in both ASCII and UTF-8 filesystem locales. The simulated partial write in each locale retained the original file and removed the verified fragment before the successful retry.

These controls cover application behavior under targeted failures and a real SQLite limit. Actual full-volume VM behavior, desktop notifications under pressure, crashes, power loss and hardware durability still require separate acceptance testing. If both history and the operator's terminal are unavailable, a warning cannot be guaranteed. Check both locations after a partial move and preserve the private history and item records together. Repeated failed cancellations can leave metadata-only preparations. Do not infer a live payload from a proof alone.
