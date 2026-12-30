# RV-A-05 · call evidence inside manual pages

At `68b4324a` the unchanged Python RV-A-05 test failed on a formatted manual.
Both engines could discard a composed signal even after finding the two
capabilities. The [paired regression tests](../../../HearthAV/tests/scanning/test_refinement_audit_regressions.py)
were added in `bd89f32d`. [ADR-0007](../../../HearthAV/docs/adr/0007-manual-http-call-evidence.md)
records the design and `2d244aa6` contains the repair.

The fix keeps evidence of supported calls with arguments when deciding
whether to suppress a finding as documentation. This also covers a call in
a separate raw slice, in either order. It adds no score for a call alone.
An empty signature and an ordinary reference retain the exemption.
Rust also follows Python's bounded whitespace rule for upload syntax. The
Rust `requests` matcher now requires a word boundary, so a suffix of an
unrelated identifier can lose a previous match. These are static checks.
They cannot establish execution or intent.

## Independent review and replay

The reviewer generated 12 symbolic pairs in plain and gzip forms plus four
ordinary documentation controls. Both engines matched 52/52 with full
coverage twice, including 24 expected signals and 28 negatives. No fixture
is executed. [replay.py](replay.py) reconstructs the checks from the public
fixtures. The review receipt digest on this Python and zlib build was
`44b78f58b5b1d4e0ebf80af1fe2e8e920f805da718e2806043156a56847c92da`.
Gzip bytes can differ across toolchains. The assertions check outcomes
independently of the printed digest.

From the repository root, with a clean checkout and the locked Cargo
dependencies available locally, run the following commands.

```sh
qa=research/refinement_audit_v1/rv_a_05
work=$(mktemp -d)
export CARGO_TARGET_DIR="$work/target"
(cd HearthAV/core && cargo build --release --locked --offline -p hearth-probe --example probe_cli)
cp "$work/target/release/examples/probe_cli" "$work/fixed"
python3 -IB HearthAV/tests/setup/test_v2_reverify_py.py TestRVA05ProseDocExecSyntaxGuard -v
python3 -B -m unittest discover -s HearthAV/tests/scanning
(cd HearthAV/core && cargo test --locked --offline -p hearth-probe)
python3 -IB "$qa/replay.py" "$work/fixed"
python3 -IB "$qa/test_manifest.py"
python3 -IB "$qa/test_timing.py"
python3 -IB research/refinement_audit_v1/scripts/benchmark_ra1.py \
  --skip-ambient --probe-cli "$work/fixed" --out-json "$work/fixed.json"
```

The 40-case refinement benchmark gave unchanged paired classifications,
17/17 expected detections and **five existing flags on 23 benign cases** per
engine. Agreement between engines does not establish correctness.

### Name selection at the scanner interface

The [CLI input](../../../HearthAV/core/crates/hearth-probe/examples/probe_cli.rs)
accepts `hint`. It reports the selected value as `hint_name`. The initial
review and the legacy benchmark sent the response key and therefore
exercised the full-path default. The revised replay sends the input key
and verifies the echo, file identity and byte counts, once with each
basename and once with each full path. The denominator remains 52.
[Protocol tests](test_manifest.py) reject a silent fallback, an unrelated
path or an incomplete read. The legacy comparison is retained as recorded.

## Paired documentation sample

[manuals.py](manuals.py) reads regular, non-symlink gzip files in the
numbered system manual directories. Run it on the same machine with a trusted
checkout and its matching executable on each side. Each output contains
only aggregate counts and digests. The input digest covers sorted lines of
`sha256(compressed bytes)`, two spaces, absolute path and LF. The comparison
includes Python decisions, scores, signal codes and limits, and all Rust
manifest fields except elapsed time.

```sh
git worktree add --detach "$work/base" 68b4324a
(cd "$work/base/HearthAV/core" && CARGO_TARGET_DIR="$work/baseline-target" \
  cargo build --release --locked --offline -p hearth-probe --example probe_cli)
python3 -IB "$qa/manuals.py" "$work/base" "$work/baseline-target/release/examples/probe_cli" \
  > "$work/before.json"
python3 -IB "$qa/manuals.py" . "$work/fixed" --compare "$work/before.json"
taskset -c 1 python3 -IB "$qa/timing.py" "$work/base" \
  "$work/baseline-target/release/examples/probe_cli" . "$work/fixed" \
  > "$work/timings.json"
git worktree remove "$work/base"
```

The [paired receipt](sample.json) was byte-identical on both revisions.
The original `rust` field covers full paths. The repeat also includes
`rust_basename`. The original Python and full-path digests matched the
earlier run. Removing only the echoed name from each Rust comparison
left zero differences between the name conventions, on either revision.
The measured input digest was
`17d90b63d1c8034eaf5d29635dbfa84990c720bf46caa461bca98999373e8377`.

| Scanner | Manuals per revision | Flagged before and after | Limited or incomplete | Changed outputs |
| --- | ---: | ---: | ---: | ---: |
| Python | 7,801 | 16 | 99 | 0 |
| Rust, full path | 7,801 | 21 | 39 | 0 |
| Rust, basename | 7,801 | 21 | 39 | 0 |

There were zero reported I/O errors. The sample is local and unlabelled.
It cannot estimate population false-positive rates. A manual that actually
contains code next to sensitive examples may still need review.

### Additional timing experiment

[timing.py](timing.py) is a post hoc comparison. Single runs under varying
load and an exploratory pair motivated a separate repeated measurement.
The first checkout and binary are A. The fixed pair are B. Use trusted
inputs, the same locked release build options and an available logical
CPU in the command above. Source revisions and executable digests are
recorded separately. The operator supplies the matching executable.

The schedule is ABBA, BAAB, ABBA, BAAB with a fresh process per run.
Within each run the existing 23 benign and 17 positive cases warm each
engine. The five stress fixtures follow. The last measurement sums the
individual scan times for every 79th eligible system manual in the
sorted list, starting at index zero. Gzip and ZIP times are fixed to
1 January 2000 UTC. Both engines receive the same relative names.
The measurements exclude file I/O and process startup.

Input, output or metric differences stop the comparison. Python output
includes detection, score, sorted signal codes and limits. Rust includes
all fields except temporary file path and elapsed time. The two flag
counts per engine use the refinement benchmark's predicate, with benign
cases first. Report the eight observations per engine and revision, and
their medians. There is no acceptance threshold or throughput claim.

The [16 runs on CPU 1](timings.json) produced the same input and output
digests. The 40 reference cases still yielded five benign flags and 17
positive detections in each engine with explicit relative names. The
following are medians in milliseconds rounded to two decimal places.

| Workload | Python A | Python B | Rust A | Rust B |
| --- | ---: | ---: | ---: | ---: |
| Minified JavaScript | 23.04 | 23.15 | 5.56 | 5.59 |
| JSON | 49.21 | 49.36 | 14.39 | 14.38 |
| HTML | 21.89 | 21.87 | 5.03 | 5.03 |
| ZIP with 512 entries | 67.40 | 67.73 | 13.55 | 13.96 |
| Bzip2 tar with 256 entries | 1.29 | 1.29 | 0.62 | 0.62 |
| Sum for 99 manuals | 2,625.99 | 2,628.98 | 76.31 | 76.40 |

The median manual total rose by about 0.11% in both engines. The
largest relative increase among the individual fixture medians was
3.0% for the Rust ZIP scan. Times varied substantially within a revision.
Baseline Python totals for the manuals ranged from 1.68 to 2.64 seconds.
These differences cannot establish a speedup, a slowdown or equivalence.

## Repository checks on the fix

- The original RV-A-05 guard, all 270 Python scanning tests and all 46
  Rust probe tests passed. Two full Rust runs each passed 491 tests with
  seven ignored. Strict Rust documentation built successfully.
- Generated ledgers, compiled C contracts and architecture audit passed.
  The privileged line count remained 147,461. S0 measured seven of 72
  metrics and returned an inconclusive overall result.
- Full Python discovery ran 2,744 tests with seven failures, one error and
  one skip. Isolated replay on `68b4324a` and `2d244aa6` reproduced the
  same six failures and one error on both. These concerned signature age,
  two desktop layouts, the routing history threshold, a shell timing limit,
  live monitor readiness and the rescue builder's mock. The additional
  audit timing test passed on both isolated runs.
- The first native source check stopped on a pre-existing ClamAV
  expectation at [test_engine.c](../../../HearthAV/tests/native/test_engine.c).
  The follow-up below checks this separate test failure.

The independent review accepted the scoped repair. Maintainer approval of
the proposed ADR and release qualification remain separate.

## Follow-up on the native scanner test

The [native engine](../../../HearthAV/native/scanner/engine.c) has treated
`CL_SUCCESS` and `CL_VIRUS` alike for an explicit potentially unwanted
indicator since `1261bcdf`. The Python receiver maps `REVIEW` to a review,
without promoting it to a match. The old test still expected `ERR` for
`CL_VIRUS` on one complete, single-layer pattern scan.

An isolated matrix of both worker modes, three statuses, four name forms
and four layer conditions gave the expected 96/96 replies. The committed
test now covers the same matrix. It requires `REVIEW` in both complete
cases and `ERR` on incomplete, missing-layer or multi-layer pattern
scans. It rejects upgrading an indicator to a hit. The prior engine at
`3feecd63` failed this control as expected. The current engine passed
with `-O0` and `-O2`. All 16 daily pattern and hash tests passed.
Production C and the Python receiver are unchanged.

The source harness then built the package and passed the clean, EICAR,
ZIP and nested review checks. The staged self-test exited 2 with the
workstation's stale daily database 28219. The harness stopped there.

For a separate control, FreshClam updated and verified a temporary copy
of the database. With daily 28226 mounted read-only in a network-isolated
environment, both `hearthav self-test` and `test_real_manual_safe_round_trip`
passed at `5f2ccb61`. The latter marks one disposable fixture safe, checks
the suppressed observation, undoes the decision and rescans. No system
database or service was changed. The original full-suite result above
includes the freshness failure.

## Scanner walk and shield relay control

The earlier readiness timeout had a separate cause on both `68b4324a`
and the integrated scanner. The monitor fixture replaced `getpwuid`
with a name-only object. The scanner's normal directory walk also reads
the home field by index, which raised a `TypeError` in the worker before
it could signal readiness.

The [live review test](../../../HearthAV/tests/monitoring/test_fast_detection.py)
now uses a complete `pwd.struct_passwd` for the disposable home and
reports worker exceptions on startup failure. All five isolated repeats
and the full 17-test module passed. The original readiness and latency
limits, ledger integrity and notification assertions still apply. Neither
the monitor nor the scanner's directory exclusions changed.
