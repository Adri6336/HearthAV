# Python scanner audit journal

Starting point `259828d`, 20 December 2026. All trials used an unprivileged process, a temporary home, local package files or disposable inert fixtures. Files submitted for scanning were never run. No service was enabled. Coverage means completion of the selected checks within their documented limits. A negative result does not certify the content.

## Protocol

Assume the design and limits are public. Measure invariants a defender needs when files are arriving, only part of a container fits, a parser raises an ordinary exception, or a process has limited resources. Observe signature, review and incomplete outcomes separately. Require identity rechecks and an explicit gap before treating a failed scan as useful evidence. Do not allow a missing review to imply that every component ran.

Use a mocked independent signature result for failure isolation, with a successful follow-up on the same healthy worker. Use ordinary text, one small generated archive per format, and paired interrupted and intact inputs for parser checks. Run the existing EICAR and negative controls through the real worker. Repeat the local package sample with the same content, ordering and definitions. Use process CPU time on generated fixtures to isolate Python work from worker startup and scheduling. Keep new regression checks independent of timing noise.

## Observations before changes

The focused suite passed 72 tests on the baseline. The existing [package sampler](../benchmarks/audit_controls.py) with `--per-group 300` collected 300 executables, 300 Python modules and 300 compressed documents. All six marker and text controls passed with ClamAV 1.5.5, daily 28216 and 3,628,218 signatures. Four executables prompted reviews and four compressed documents had coverage limits. There were zero matches and zero errors. The ordered path and content fingerprint was `01b381b1c4e9255070303a519ee5c3d05e1df9949f8b27c7c9cc663d99e71248`. The files overlap a previous audit and have no independent clean labels. These counts describe review workload only.

| ID | Observation on baseline | Acceptance criterion |
| --- | --- | --- |
| R01 | A simulated ValueError from the legacy static rules or the ZIP inventory escaped the scan, exposed its diagnostic and left the independent signature call count at zero. The corresponding HearthProbe exception was already handled. | Record a fixed coverage message, preserve evidence, call the signature worker once on eligible files, and withhold clean training and automated action. Exercise the offline and secondary review paths too. |
| R02 | Incomplete input reached the public buffered API. Four bytes supplied with a declared length of twenty returned a clean verdict. A truncated inner ZIP directory and ten bytes of a gzip header inside otherwise valid outer ZIPs produced no coverage finding. | Mark missing bytes and incomplete recognized nested formats. Keep the read and extraction bounds, ordinary text and valid archives as controls. Preserve the desktop policy for intentional samples of unclassified files. |
| R03 | A 600-byte prefix of an ordinary TAR file returned no limit, both raw and gzip-compressed. An archive extending beyond the 512 KiB desktop prefix also returned no limit at a member boundary. | Record incomplete recognized archive structure and sampled archive contents. Distinguish complete small archives from interrupted headers, records and clipped samples. |
| R04 | A damaged stored ZIP member returned no gap. A valid 22-byte empty ZIP reported a failed metadata read. | Check the length and CRC of unpacked data within existing caps, preserve review evidence on mismatch, and accept a verified empty inventory only. |
| R05 | A warm 512 KiB file of simple JavaScript declarations took 155 ms median process CPU across three calls to inspect_static. Profiling attributed 85 ms to regular expression searches and 30 ms to literal collection. The latter materializes the whole candidate list before enforcing the attempt count. | Stream bounded work and reduce redundant scans where results can be shown equivalent. Compare independent controls and paired CPU measurements, including controls unlikely to benefit. |
| R06 | A simulated profile scorer exception after an independent signature match produced only one error containing the raw exception. An exception in secondary review also lost the earlier results. The encrypted ZIP and static read messages mapped to generic event IDs. | Keep the match and the explicit failure, redact internal diagnostics, give known coverage messages stable IDs, and prevent an automated response or cache entry on errors. |

Five of the first six new test methods failed in the unmodified tree, with seven failing subcases or errors. Control-C propagated as expected. Separate tests reproduce the baseline findings above.

**R01 and R06 follow-up.** Simulated allocation failures in the initial offline read and the desktop digest raised MemoryError. Exercise these operations without inducing real memory pressure. A recoverable allocation failure must keep the worker eligible to scan and invalidate the digest. A killed process or system-wide out-of-memory condition is outside this test.

## Corrections and retests

**R01 and R06.** The desktop and offline callers now isolate the rule and inventory calls, preserve the independent signature check, and keep the original gap if the offline retry fails. Profile and digest failures retain earlier evidence. Diagnostic strings stay out of alerts. All seven component-failure tests passed. The first broader run had one local IPC permission error in the restricted environment. With local Unix sockets available the 118-test run passed before the added allocation case.

**R02.** Four new tests failed before the change in twelve subcases. They now pass with intact and interrupted ZIP, gzip, bzip2 and XZ members, invalid declared lengths including zero-byte samples, and a patched 16-byte input cap. The public buffered API reports mismatched lengths and applies the 32 MiB cap before calling the parsers. Planned desktop sampling remains a separate interface. Recognized archives clipped by the scanner now report a gap even when the prefix ends exactly between records.

**R03 and R04 follow-up.** A verified ZIP inventory triggered a name-based review and skipped further static parsing. The large pinned ZIP test therefore had just a review even though its body extended beyond the prefix. Require the review and an explicit coverage gap without extra descriptor reads. Also test the reviewed archive against the same intact and damaged controls as the ordinary ZIP.

**R07.** The [archive guide](../../HearthAV/ARCHIVE-STORES.md) described a concentration requirement removed in the source. Its broad archive name hint also reused a ZIP-specific message for TAR and other formats. Keep distinct names and explicit limitations in the guide, correct the descriptions while retaining stable event IDs, and test that alerts disclose no member names.

**R03.** The parser records unverified TAR terminal blocks, incomplete ar records and missing CPIO trailers. GNU metadata headers also consume header slots. A name-based review on an archive extending beyond the prefix now carries its own coverage notice with unchanged descriptor read bounds. Five boundary tests had 18 failing subcases or assertions before these changes. All passed afterward within a run of 53 scanner and archive tests.

**R03 follow-up.** A changed TAR member name with an inconsistent header checksum, and a second archive following terminal blocks, produced no limit. Require an explicit gap for inconsistent metadata and unexamined trailing data. Retain content evidence where available.

**R08.** With an eight-byte extraction cap, two compressed copies of the same four-byte note fit. Three copies also produced no gap. Deduplication only charged the first occurrence, after decompression had already consumed work. Charge actual output to the per-file cap, keep one downstream copy for identical bytes, and check equality and over-budget cases for ordinary and nested archives.
