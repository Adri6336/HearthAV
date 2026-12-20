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

**R03 and R04.** The bounded reader now checks TAR header sums and trailing data, ZIP directory counts, local header fields, observed member sizes and CRCs. These are consistency checks only. A verified empty ZIP does not create a false gap. The metadata rule can still report a name-based review when the body is damaged. Four new tests failed in nine subcases or assertions before the correction. The revised contract and related tests passed 58 cases. A separate deterministic matrix compared the bounded Stage 0 reader with Python zipfile on 320 valid archives. It crossed four methods, seekable and streamed output, normal and forced ZIP64 local headers, five payload sizes, ASCII and Unicode names, and two comments. Both versions returned all nonempty payloads without gaps. The stricter desktop ZIP metadata rule has narrower format support.

**Cost check.** Repeating the entire analysis on an archive that already had a name-based review cost 245 ms process CPU for three 128 KiB random members stored without compression and 232 ms with DEFLATE. The original metadata-only path took 0.09 ms for either. Retaining that review and running only the bounded container parser to measure coverage cost 1.64 ms and 2.01 ms respectively. These exploratory medians used seven warm scans after two warmups with deterministic bytes from Random(343) and a pinned descriptor. The production change uses this last path. No additional descriptor reads are required.

**R08 follow-up.** The first shared-budget tests failed in six subcases or assertions. Five identical gzip members invoked the inner decoder five times even though only one view was retained. With a one-layer test ceiling a gzip-wrapped TAR also went directly to the TAR reader without the usual depth check. Apply the same depth and byte rules to that path. Only reuse a nested archive analysis when the same bytes already had at least as much recursion budget.

**R08.** The reader now charges bounded decoder output as it is produced, including output discarded on a ratio stop. It charges stored views before deduplicating them. An identical nested container is only reparsed when a shallower visit permits deeper analysis. All five shared-budget checks passed alongside the 18 earlier scanner audit tests. The gzip decoder was invoked once for the five-copy case. The size check can request one additional byte to detect an overrun. That byte is discarded.

**R05 profiling.** The 512 KiB declaration case spent about 43 ms matching defensive-document prose and 31 ms in three statistical feature expressions. Those features need explicit syntax, and neither headings nor code quotation examples were present. A repetitive 512 KiB Markdown heading fixture took 472 ms including checks of every block for agent commands. The literal collector alone allocated 10,107,635 peak traced Python bytes on 4 MiB of repeated ordinary identifiers. Compare measured CPU and peak allocations after streaming the candidate iteration and gating work on prerequisites, with identical outputs required on paired controls.

**R05, literal work.** The old implementation enumerated all 2,000 text matches when the attempt ceiling was set to eight. The iterator stops after at most nine in that test. A cheap alphabet-run check excludes impossible regular-expression work in 64 KiB blocks with overlapping boundaries. The 4 MiB ordinary-identifier case now peaks at 131,644 traced bytes inside literal collection. The existing inspection tests and two new literal checks passed, including 50 edge placements. A differential run compared 1,088 ordinary and seeded byte strings, including lengths around 4,096 and 65,536, and found identical projected text sequences.

**R05, text analysis.** Delay prose classification until it can affect a finding. Match agent paragraphs lazily and leave the HTML and configuration checks independent. Skip statistical expressions when their required literal tokens are absent. A differential comparison with baseline returned the same capability and signal objects for 12,000 seeded single-view and multi-view fixtures, including 2,305 remote execution and 2,222 agent review signals. It also returned the same feature and score objects across 2,048 statistical syntax fixtures. These are implementation-equivalence checks with text fragments. They provide no estimate of malware sensitivity. The focused runtime suite passed 152 tests.

**Intermediate package check.** With the scanner at `2aa8443`, the unchanged worker and revised scanner passed all six real functional controls on the same engine and corpus fingerprint. Group and reason totals were identical, including four reviews and four incomplete results. Total scan time excluding initialization fell from 28.660 to 27.584 seconds in these two single observations. Other processes, filesystem caches and native scanning affect these timings. The synthetic CPU results below isolate the Python pass.

**R07 follow-up.** Empty placeholder names triggered a private credential collection review in both ZIP and TAR. A TAR of nonempty labels was described as a ZIP. An ordinary 33-entry ZIP containing the same four synthetic labels and 29 documents generated a broader review in the early check but only a directory limit in the manual scan. The 32-entry fixture produced the verified inventory review. Do not count empty placeholders. Distinguish broader hints from verified ZIP metadata. Keep one review when both checks see the same strict collection, keep the original metadata gap and independent review when a complete input is available outside the narrow format, and measure the cost of additional work.

**R07.** The verified ZIP review keeps its original text and ID. A broader archive hint now uses `probe.archive_names` and counts nonempty entries. The early and full check on a valid 33-entry ZIP retain one broad review and the directory gap. Historical entries are untouched. An old approval for what used to be a ZIP-specific message may prompt another review if only the broad rule applies. The four new archive-message tests all failed before the change and passed afterward. The early monitor also needed to prefer the verified ZIP result when both descriptions applied. The older monitor emitted two reviews in the strict ZIP regression with the new ID.

**R07 fixture follow-up.** The stand-alone `test_archive_stores.py --control` helper writes the same four synthetic credential labels as the positive fixture along with sixteen unrelated notes. It now always earns a review, while the [guest assertion](../../HearthAV/vm/quarantine.py) requires zero events. Keep the mixed positive regression intact, and provide a genuine 20-entry negative control with only one profile family. Verify both generated files with the unprivileged real worker.

**R07 VM helper.** In a disposable directory, generated both fixtures with the standalone helper and verified its printed digests. Appended an inert archive comment as in the guest test. The real worker returned no findings on the 20-entry control and one verified ZIP review on the four-entry collection. Both final stamps matched. This tests the helper on the host. It does not certify guest deployment or a signed build.

## Integrated checks

The monitor change in `db145f9` resolved the duplicate strict and broad review. The two relevant regression tests exercise a verified inventory and a broader hint that coexists with a directory limit. Each yields one review and zero action requests. The new [scanner suite](../../HearthAV/test_scanner_contract.py) contains 34 test methods.

Integration initially failed two managed response checks. The new readiness check required a monitoring phase that the test status omitted. Running the blue team’s test file alone supplied the phase but lacked separate worker liveness mocks. The merged source at `678565d`, with test changes from `494dedd` and `c63c31d`, passed all 263 tests listed below. This was an unprivileged temporary export with local Unix sockets for the IPC tests.

## Paired CPU measurements

The [benchmark](../benchmarks/hearth_scanner.py) compares the scanner sources in `259828d` and `d78a25c`. Each of eight pairs used two fresh Python 3.10.12 processes on x86-64. The order of the two builds alternated each round. Each process generated identical inert inputs and used one warmup and one timed call to `inspect_static` per case on a pinned descriptor. Measurements include cached file reads and Python parsing. They exclude setup, user interface, ClamAV, full-file digest work and monitor scheduling. Negative differences mean lower process CPU time after the changes.

The [individual observations](../benchmarks/hearth-scanner.json) include hashes of the scanner modules and generated inputs, plus the nonempty outcomes. A fresh replay matched both source hashes, the fixture hash, all outcomes and all 320 valid ZIP matrix cells in each build. The matrix tests the bounded container reader separately from the stricter ZIP inventory. Times below are milliseconds. The last two columns summarize paired differences, so their medians can differ from subtracting the column medians.

| Inert fixture | Baseline median | Revised median | Median change | Range of changes |
| --- | ---: | ---: | ---: | ---: |
| `arithmetic.py` | 168.65 | 48.53 | -120.21 | -123.31 to -118.88 |
| `blank.dat` | 37.81 | 17.29 | -20.31 | -21.34 to -19.17 |
| `declarations.js` | 152.41 | 45.00 | -107.02 | -112.90 to -103.63 |
| `deflated.zip` | 131.27 | 82.36 | -48.31 | -50.49 to -44.30 |
| `entries-32.zip` | 123.10 | 66.40 | -56.78 | -65.49 to -54.80 |
| `entries-33.zip` | 0.06 | 67.38 | +67.33 | +66.75 to +70.88 |
| `headings.md` | 260.55 | 38.55 | -222.09 | -226.01 to -219.68 |
| `identifiers.py` | 116.06 | 58.38 | -56.85 | -64.69 to -54.02 |
| `labels-32.zip` | 0.29 | 1.82 | +1.54 | +1.48 to +1.66 |
| `labels-33.zip` | 0.05 | 82.34 | +82.28 | +81.59 to +84.95 |
| `paragraphs.txt` | 75.85 | 33.20 | -42.71 | -44.65 to -42.20 |
| `review-deflated.zip` | 0.11 | 1.92 | +1.81 | +1.76 to +1.88 |
| `review-stored.zip` | 0.11 | 1.64 | +1.53 | +1.46 to +1.59 |
| `stored.zip` | 212.31 | 109.16 | -103.49 | -118.07 to -99.72 |

The six standalone text and blank inputs are 512 KiB each. The stored and deflated document fixtures contain 30 notes of 15 KiB each. The two reviewed archives each contain three 128 KiB random members with synthetic names. The verified name reviews cost an additional 1.5–1.8 ms in these cases, including bounded content checks. The 32- and 33-entry archives each use 8 KiB per note, with three filenames changed for the labeled group. The old manual path stopped at a metadata limit for 33 entries. The revised path keeps that limit and spends additional CPU time on independent checks when all bytes are available. The 33-entry labeled archive now retains the same broad review as the early monitor. The two unlabeled archives took 66–68 ms with the revised scanner.

For a separate 4 MiB identifier sample, peak Python memory traced inside literal collection fell from 10,107,607 to 131,616 bytes in all eight pairs. This excludes the input buffer and other scanner work. These measurements do not predict total process memory, device energy or real-world scan speed.

## Package controls after the rule changes

The [package results](../benchmarks/hearth-scanner-packages.json) use Pop!_OS 22.04 LTS, Python 3.10.12, the same ClamAV 1.5.5 worker and database, and Landlock ABI 10. Candidate `db145f9` contains the frozen scanner rules from `d78a25c`. Neither run used a holdout. From dpkg inventories, the [sampler](../benchmarks/audit_controls.py) orders names by SHA-256 of each relative path. It takes the first 300 eligible regular files in each of three groups, in sequence. It samples direct children of `/usr/bin`, then `.py` files under versioned Python library trees in `/usr/lib`, then `.gz` documentation under `/usr/share/doc`. Files must be nonempty, at most 512 KiB, consistent with the local package checksum and distinct by content across all groups. Local metadata consistency does not establish authenticity.

The same fingerprint, engine fields, controls and aggregate reason counts were reproduced. All three plain-text controls were quiet and all three EICAR controls matched, raw and at one and two ZIP layers. The 900 package files produced four executable reviews, four documentation limits, zero matches and zero errors. Startup took 11.479 seconds initially and 12.831 seconds after changes. Total elapsed scan time across package files was 28.660 seconds and 26.702 seconds respectively. Each build has one observation here. Cache state, process load and the native worker can change these values. A package review merits human triage. The sample cannot measure general false-positive rates, resistance to targeted attacks or remediation safety on another distribution.

## Reproduce

Use a trusted source checkout, an ordinary account and a temporary home. Run these commands from the repository root. The real-worker commands require the matching native worker, installed ClamAV libraries, local definitions and the dpkg inventory. The package sample changes across machines or package updates.

```sh
base=$(mktemp -d)
mkdir "$base/home"
export HOME="$base/home"
git archive 259828d HearthAV | tar -xC "$base"
python3 -IB research/benchmarks/hearth_scanner.py --baseline "$base/HearthAV" --matrix --rounds 8
python3 -IB research/benchmarks/audit_controls.py --source "$base/HearthAV" --per-group 300
python3 -IB research/benchmarks/audit_controls.py --per-group 300
cd HearthAV
python3 -B -m unittest test_monitor_audit test_scanner_contract test_scan_audit test_archive_stores \
    test_hearthprobe test_inspection test_offline_parallel test_intake test_adaptive \
    test_adaptive_immunity test_fast_detection test_daily_hash test_daily_pattern \
    test_decisions test_audit test_recovery
```

The integration command needs the merged source with both monitor and response changes. The package timings and matrix results apply only to the source revisions recorded here. No signed preview was modified.
