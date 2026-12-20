# Rust scanner and evaluator journal

The baseline is `77f5565`, with unchanged Rust code from `259828d`. Tests began 20 December 2026. The Python rules, verdict thresholds and separate package holdout remained frozen. Compiled offline with the existing Cargo lock, a private cache and separate targets on Pop!_OS 22.04 LTS x86-64 using Rust 1.95.0. Used generated local files in a private temporary directory. No submitted file was executed.

## What a complete result means

The [example evaluator](../../HearthAV/core/crates/hearth-probe/examples/probe_cli.rs) reports JSONL for data read from a path. The [library](../../HearthAV/core/crates/hearth-probe/src/lib.rs) can express both a review and a coverage gap. A caller needs to know if it gave the library only a prefix, or if the reader failed to identify the requested file.

The [worker](../../HearthAV/core/bins/hearth-scan-worker/src/main.rs) has a three-state protocol over a private Unix socket. A positive can return `review` even when coverage is unknown. Both `review` and `incomplete` cause the [on-demand monitor](../../HearthAV/monitor.py) to request the full signature pass for eligible files. A stable negative without other findings in the optional trial can result in a quick-only coverage warning. Managed enrollment requires the full pass. Verify this behavior with simulated decisions and the same response bytes from the built worker. A negative says nothing about formats outside supported checks.

## Baseline observations and acceptance criteria

| ID | Measurement | Required result |
| --- | --- | --- |
| RS01 | A 27-byte note capped at 8 bytes reported size 8, no gaps and complete results in both evaluator modes. A symlink to the note was silently followed. A named pipe without a writer failed to finish within one second using the release evaluator. | Report the source size and bytes reviewed, mark clipping in every requested mode, and preserve an equal-size control. Reject non-regular and final symlink targets promptly and record unstable reads. |
| RS02 | A manifest with a nested metadata path before the requested top-level path scanned the metadata target instead. A valid escaped non-BMP character disappeared from a filename, selecting a different local note. A non-string path produced no row. Invalid UTF-8 in standard input stopped the batch before its last valid target with exit zero. | Use a JSON parser for top-level paths, preserve valid Unicode and make invalid records or input errors observable. Avoid silent loss of later valid requests. Keep the existing plain path input option. |
| RS03 | The complete TAR, ar and CPIO notes were quiet. The evaluator also returned complete on the same TAR missing end blocks, directly and in gzip, a changed TAR header checksum, partial ar header, missing ar alignment byte, and CPIO missing its trailer. | Signal unfinished records and mismatched metadata. Keep valid, empty and exact-boundary controls quiet. Preserve earlier observations on partial input. |
| RS04 | Damaged stored ZIP text, an inconsistent member name and a shortened ZIP comment all produced complete results. A clipped directory was already incomplete. | Verify the observed payload and central and local fields within existing bounds. Exercise streamed, ZIP64 and empty members without requiring another extraction pass. Keep reviews when structural checks fail. |
| RS05 | The first eight bytes of ordinary bzip2 and XZ notes were considered complete, both alone and inside ZIP. A nested four-byte ZIP marker and the first 300 bytes of a TAR were also quiet. The same gzip controls already reported a decode failure. | Identify incomplete recognized container headers at the root and in extracted views. Avoid treating an unrelated filename or ordinary text alone as an archive. |
| RS06 | An archive of four empty synthetic placeholders prompted an archive review at tier 4 in both ZIP and TAR. Nonempty labels prompted the same review. | Count only nonempty file entries for the advisory name signal and retain the nonempty control. Do not alter scores or thresholds. |
| RS07 | Both eight and nine copies of one 512 KiB stored note produced complete results with the documented 4 MiB extracted-byte cap. The note contained deterministic bytes from Random(991). The reader charged output only after deduplication. | Charge byte work before merging identical views, including compressed wrappers. Keep one downstream copy. Verify boundary cases and measure CPU and memory effects. |

The actual debug worker returned `no-match` for the unfinished TAR, CPIO and ar, damaged ZIP, nested bzip2 prefix and short inner ZIP. It returned `review` for the empty and nonempty labels and `incomplete` for a partial ZIP directory. A final ordinary note still returned `no-match` on the same socket. The tests use read-only descriptors, a local socket pair and a private worker. Installed services were untouched.

## Progress and follow-up

**Baseline regression harness.** The six methods in [test_probe_reporting.py](../../HearthAV/core/tests/test_probe_reporting.py) produced 70 assertion failures and seven errors across their subcases. These are repeated observations of the issues above, including the same input with and without a path hint. Six missing byte counts and one blocked pipe account for the errors. The worker tests passed real descriptor replies through the on-demand monitor. Only the signature engine, database stamp and enrollment decision were mocked.

**RS01 and RS02.** The evaluator pins a Linux regular file and verifies size, timestamps and path identity after scanning. It distinguishes source size from bytes supplied, labels clipping and emits incomplete read failures in each requested mode. Manifest parsing now uses the workspace’s existing JSON library. Invalid or over-limit records get a line-number diagnostic and exit 2 after the rest of the valid records are processed. The reader accepts at most 1 MiB per line including its terminator. The dependency changes affect the example only. Two example unit tests and three evaluator integration methods passed.

**RS03 and RS05.** Interrupted TAR, ar and CPIO records and clipped compressed headers now produce coverage gaps. The same Rust library returned no gap for 127 and 128 entries in ar and CPIO, and reported the expected cap at 129. Empty TAR headers were counted up to 512, with an explicit cap at 513. The CPIO trailer fits after the last permitted entry. A text note starting with the same six digits as a CPIO header stayed quiet.

**RS04 follow-up.** A second set of paired ZIP controls compared copies of the same stored note. Inconsistent local CRC, central CRC, local method or local size metadata each returned complete on the baseline. A shortened central directory already produced a gap. Verify all four fields and the resulting body, and retain the existing behavior on a complete directory with data descriptors. In the 320-cell valid ZIP matrix, the baseline evaluator returned zero gaps and zero reviews.

**RS07 follow-up.** Packed a 475,136-byte deterministic note into a 481,280-byte TAR. Used different gzip timestamps to represent four or five independently archived copies. The sum of compressed members, decoded TAR buffers and unpacked notes was 3,873,484 or 4,841,855 bytes. Both were complete in the baseline evaluator. The first fits the existing 4 MiB ceiling and the second exceeds it. A control with twelve identical gzip members repeated the same decoder work. Retain complete coverage for that control by reusing equivalent or deeper previous analysis. Preserve a shallower revisit when it supplies additional depth. Validate exact and excess accounting without repeating the larger input in each unit test.

## Results

**RS04 and RS06.** The ZIP reader now compares local and directory names, flags, methods and fixed metadata. It allows streaming writers to defer sizes and CRCs. On decoded output of the declared length, it checks CRC without another decoder pass. The reviewed damaged ZIP keeps both the evidence and the gap. The valid matrix still produced zero reviews and zero gaps. It crossed four compression methods, seekable and streamed output, normal and ZIP64 local headers, five sizes, two names and two comments. Python zipfile read back every generated member. The Rust comparison checks evaluator results. The matrix does not independently verify every intermediate Rust buffer. Empty ZIP, TAR and CPIO placeholders were quiet. All three nonempty collections retained reviews.

**RS07.** Before the fix, a unit test with eight bytes of available budget and two equal four-byte notes still had four bytes remaining. A nested revisit test charged 68 bytes instead of 172. Both tests now pass. The reader charges each output handed to the view collector, checks equality against retained bytes and reuses nested work at equal or greater depth. A shallower visit can still inspect additional layers. Wrapped TAR data is charged separately from the extracted members. The four-day and eight-copy fixtures remained complete. The five-day and nine-copy fixtures reported limits. The twelve identical gzip members remained complete.

**Integration.** Rechecked the combined Rust scanner, worker manifest, monitor and lock corresponding to `af91756` with Wasmtime 48.0.12 and the packaged YARA-X protocol modules. Seven selected bounded-reader and budget tests, two evaluator unit tests and three benign worker tests passed. Clippy with warnings denied passed for all targets of both packages. The eight [integration tests](../../HearthAV/core/tests/test_probe_reporting.py) passed with the debug worker and evaluator. The existing [worker release check](../../HearthAV/core/tests/release.py) also passed, including descriptor permissions, size limits, compressed controls, the inert test marker, confinement checks and recovery on a subsequent note.

The integration harness now sends 46 generated cases through both evaluator modes and through one private worker used by the on-demand monitor. Of those, 17 were quiet and complete, 25 had only a gap, three had only reviews and one had both. When both apply, the worker still returns a review. Both review and incomplete replies invoked the stub signature pass. An ordinary follow-up note on the same worker produced the quick-only warning. An enrollment change required the signature pass. These tests verify decision routing separately from the [real ClamAV controls](hearth-red.md).

## Paired resource measurements

The [benchmark script](../benchmarks/hearth_rust_scanner.py) ran six pairs per fixture on release evaluators from `77f5565` and `97b69d5`. Every process evaluated the same file 16 times in content-only mode. The order of the two builds alternated. GNU time reported user and system CPU rounded separately to hundredths of a second and maximum resident set size. The [raw results](../benchmarks/hearth-rust-scanner.json) include build and fixture fingerprints. A separate replay reproduced the inputs and package results.

The table reports median CPU milliseconds **per 16-file batch**, including one process startup, reading and JSON output. The changes and ranges come from subtracting paired measurements. The last two columns show medians of the process high-water marks in KiB. Negative differences mean lower CPU after the changes.

| Input | Before | After | Median CPU change | Range | Before RSS | After RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `copies-8.zip` | 420 | 450 | +25 | +20 to +40 | 21944 | 22110 |
| `copies-9.zip` | 440 | 465 | +30 | +20 to +40 | 22436 | 22592 |
| `days-4.zip` | 335 | 335 | 0 | -30 to +30 | 16476 | 16466 |
| `days-5.zip` | 350 | 340 | -10 | -40 to 0 | 16424 | 16476 |
| `same.zip` | 575 | 280 | -295 | -310 to -230 | 16818 | 16926 |
| `text.py` | 110 | 110 | 0 | -10 to 0 | 17464 | 17548 |
| `unique-deflated.zip` | 3020 | 3015 | -5 | -200 to +110 | 18336 | 18320 |
| `unique-stored.zip` | 2785 | 2800 | +25 | -10 to +120 | 18332 | 18280 |

The largest improvement was on `same.zip`, the twelve identical gzip members. Each repeated stored-member case required more CPU in all six pairs, about 1.6–1.9 ms per scan by paired medians. The two unique archives each used 32 different 12 KiB deterministic random members. Their pair ranges included differences in both directions. The largest increase in median peak RSS was 166 KiB. The measurements include evaluator overhead and exclude the confined worker’s YARA-X runtime, ClamAV, monitoring and notifications. They do not show whole-device resource use.

**Discovery sample.** The same first 300 dpkg files per group and the [same fingerprint as the Python check](hearth-red.md#package-controls-after-the-rule-changes) were used without accessing the independent holdout. Across 900 files both release evaluators reported three executable reviews and four document size limits. No per-file detection, top signal, incomplete flag or gap list changed. These results measure only the Rust library in content-only mode. The worker can also return a YARA-X review. Package files have no independent clean labels.

## Reproduce

From the repository root, use a trusted checkout and a populated offline Cargo cache. The benchmark needs GNU time. Its optional `--packages` step uses the host dpkg inventory. Omit that argument for generated files alone.

```sh
lab=$(mktemp -d)
for revision in 77f5565 97b69d5
do
    mkdir "$lab/$revision"
    git archive "$revision" HearthAV/core | tar -xC "$lab/$revision"
    (cd "$lab/$revision/HearthAV/core" &&
      cargo build --target-dir "$lab/build-$revision" --offline --locked --release -p hearth-probe --example probe_cli)
done
python3 -IB research/benchmarks/hearth_rust_scanner.py \
    "$lab/build-77f5565/release/examples/probe_cli" \
    "$lab/build-97b69d5/release/examples/probe_cli" --rounds 6 --count 16 --packages

cd HearthAV/core
export CARGO_TARGET_DIR="$lab/current"
cargo build --locked --offline -p hearth-scan-worker
cargo build --locked --offline -p hearth-probe --example probe_cli
cargo test --locked --offline -p hearth-probe --lib -- text_budget_reports binary_view_budget coverage_tests
cargo test --locked --offline -p hearth-probe --example probe_cli
cargo test --locked --offline -p hearth-scan-worker -- rule_smoke benign_samples_produce_zero_matches round0_legacy_false_positives_stay_clean_in_both_engines
cargo clippy --locked --offline --all-targets -p hearth-probe -p hearth-scan-worker -- -D warnings
python3 -IB tests/test_probe_reporting.py "$lab/current/debug/examples/probe_cli" "$lab/current/debug/hearth-scan-worker"
```

The [reader guide](../../HearthAV/core/crates/hearth-probe/README.md) explains protocol scope and paths. The 4 MiB accounting applies to one Stage 0 root, excludes temporary decoder workspace and does not cap every downstream stage. No live threats, installed services or signed artifacts were used to establish these results. No claim of sensitivity to novel or targeted threats follows from these controls.
