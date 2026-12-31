# Repository validation for the parser comparison

31 December 2026 UTC · [Research results](FINDINGS.md) · [Earlier C1 controls](../C1_VALIDATION.md)

The parser and gate are in `d0c7636c`. The `HearthAV/src` tree stayed at
`31628b83b1f48f39ed111094fbe146fdee92062a` through the headless test
repair in `6a20a2f4` and the documentation tool change in `4932b1f8`.
These checks cover integration and test conditions.
They grant no extra evidence to H1, H2, H5a, H8 or H9.

## Repository checks

The full and staged GTK runs used two disposable Git checkouts on Linux
x86-64, Python 3.10.12, ClamAV 1.5.5 and daily 28226. Both had private
homes, temporary storage, Xvfb, PID and network namespaces and disjoint
CPU sets. Each package build and the signature, archive and inspection
self-tests passed before Python discovery. No package was installed.

| Checkout and mode | Tests | Passed | Failed | Skipped | Seconds |
| --- | ---: | ---: | ---: | ---: | ---: |
| `d0c7636c` full source with GTK | 2,758 | 2,754 | 3 | 1 | 833.210 |
| `d0c7636c` staged with GTK | 2,763 | 2,743 | 4 | 16 | 760.985 |
| `6a20a2f4` documentation and audit only | 171 | 170 | 1 | 0 | 150.162 |
| `6a20a2f4` staged headless | 2,763 | 2,740 | 1 | 22 | 671.252 |
| `4932b1f8` staged headless | 2,765 | 2,743 | 0 | 22 | 627.146 |
| `4932b1f8` documentation and audit only | 173 | 172 | 1 | 0 | 117.874 |

The suites overlap. Each row has its own denominator. The full checkout
skipped the Clang/BPF compile check because Clang was unavailable.
The original H2b 150 ms clipboard test and AM-23 veto check passed in
both GTK runs. The final headless package run passed the S0 and S1 exit
checks, native build, package self-test and Python discovery. The
headless suite excludes the six opt-in GTK checks. It cannot settle
the two layout failures.

- **Two desktop layouts failed in both GTK runs.** The Safe list button
  extended to pixel 855 in the 800 × 600 compact layout and pixel 1,014
  in the 980 × 680 layout at 1.25 text scale. The same tests on
  `b68164fa` reproduced the same positions. The other four appearance
  checks passed. The production desktop was unchanged.
- **The documentation cache exceeded 500 ms.** Its median was 567.25 ms
  in full discovery and 525.97 ms in the first documentation run.
  The final documentation run took 505.03, 489.94 and 502.95 ms on the
  three warm checks, yielding a 502.95 ms median. The cold and warm
  graphs matched. A separate warm `cProfile` run on `4932b1f8` recorded
  zero calls to `analyze_rust_source` or `_scan_rust_long_functions`.
  The cache hit avoided the parser entirely.
  In six alternating blocks per revision, the median of the three-call
  medians was 500.99 ms on `b68164fa` and 493.82 ms on `6a20a2f4`.
  The old checkout passed two of six blocks and the updated one passed
  four of six. The [recorded values](supplementary.json) include cold
  generation, cache population and every warm timing. Neither revision
  reliably met the existing limit.
- **Two staged setup checks depended on the location of the test home.**
  H11 and H13 failed with a temporary home under `/tmp`. The installer
  validates candidate homes against the account home. Focused repeats on
  both revisions failed under `/tmp` and passed with the private build
  directory under the account home. No trust check or assertion changed.
- **Headless discovery exposed a test crash.** Without a display, GTK
  imported but creating a real step row in the mock drawer crashed Python.
  The same test faulted on `b68164fa` and `d0c7636c`. The [test repair](../../../HearthAV/tests/hearthshell/test_hearthshell_cert_chain.py)
  supplies mock box and label constructors only in that situation and
  checks that all three rows are still added. All 14 certificate and
  drawer tests then passed both headlessly and on Xvfb.

The offline policy and managed-image tests passed separately. A private
mount namespace hid the trusted ownership of `/tmp` from the sandbox
launcher. With normal ownership visible, all six sandbox and 12 desktop
policy tests passed under an ordinary account with a disposable home.

## Rust documentation parser

The only failure in the first complete headless run was RC2-01. The
[source extractor](../../../HearthAV/tools/arch/extract_rust.py) took
276.94 ms, exceeding 250 ms. Both the extractor and the original test
were identical to `b68164fa`. This failure was independent of the
HearthShell parser measured by AM-23.

The extractor built a list of 43,000 incomplete declarations in a
single line while looking for bodies spanning at least 300 lines.
[ADR-0010](../../../HearthAV/docs/adr/0010-rust-function-span-bound.md)
uses the existing line index to skip this search where the file is too
short. The original test and limit are intact. Two [additional tests](../../../HearthAV/tests/docs/test_redteam_r2_fixes.py)
cover the inclusive boundary and the general scanning path on a long
file containing the same incomplete declarations.

We timed just the original call to `analyze_rust_source` with
`time.perf_counter_ns()` in fresh Python workers on one logical CPU.
Each timing column contains six measurements in milliseconds.

| Pair | First revision | `6a20a2f4` | `4932b1f8` |
| --- | --- | ---: | ---: |
| 1 | Old | 347.433 | 206.092 |
| 2 | New | 182.622 | 98.421 |
| 3 | Old | 181.969 | 103.161 |
| 4 | New | 179.921 | 102.638 |
| 5 | Old | 206.742 | 102.638 |
| 6 | New | 189.686 | 103.597 |
| Median | | **186.154** | **102.900** |

All 12 calls returned identical metrics. We also called
`analyze_rust_source(text, rel=path)` for all 222 tracked Rust files
under `HearthAV/`. Both revisions found 42 long functions. The maps
from repository path to the full result had identical SHA-256 digests
using compact JSON, sorted keys and ASCII escaping. Both gave
`0dc646bec0a1c2466ef280d8c201c34aeb5c2c0f691b2585d49ac04fb969446d`.
Cold generation with `--no-cache --check` reproduced the checked-in
graph. No Rust runtime source changed.

## Rehearsing a later phase

In a disposable clone without a remote, we exercised the tracker using
temporary phase registrations in both programmes. The tracker blocked
both acceptance and rejection when the comparison was absent and again
while the pair was present but uncommitted. After committing the archive,
the tracker published and read back both simulated decisions against
one comparison. Truncating the raw recording made verification fail.
The simulated phase records, revisions and outcomes stay outside the
research archive. No C2 work was scored.

The rehearsal used the same `4932b1f8` product tree on both sides,
including the same graph, probe suite and native helpers. It ran at
lower scheduling priority (`nice -n 15`) on one logical CPU during
the staged package run. The table preserves all AM-23 maxima in ms.

| Side | 1 | 2 | 3 | 4 | 5 | 6 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Before | 77.30 | 146.36 | 84.52 | 147.46 | 76.59 | 81.94 |
| After | 147.99 | 80.09 | 84.35 | 90.17 | 81.81 | 87.52 |

Three of the 12 runs missed 100 ms. No run exceeded 250 ms. The
collector correctly flagged a lost target in pair 1 and preserved the
measurements for review. These are observations under different host
conditions from the planned parser comparisons. They show why the
quiet-host result cannot guarantee a deadline on a busy machine.

## Research and governance

The joint regrade checked all six archived pairs, the profile, the
[original static audit](README.md#the-original-static-audit) and the
published study evidence. The 18 historical comparison tests, 23 tracker
and decision tests and 19 Unified C0 tests passed. The offscreen smoke
test rendered both notebooks, all 17 cards and eight pages. Missing
records showed a warning and switching programmes while a verification
was pending retained the selected programme's results.

The architecture and contract checks retained zero upward edges, 147,461
privileged lines against the 147,463 ceiling and 32 of 32 active contracts.
The overall contract ledger remains at 32 of 38 with the existing
`A3-DIV-001` gap. The advisory backtest passed at 50.68%. The existing
experimental blocking backtest remained below its 60% threshold at 36.76%.
The parser changes require independent Law 4/5 review and review of
[ADR-0009](../../../HearthAV/docs/adr/0009-hearthshell-literal-scanning.md)
and [ADR-0010](../../../HearthAV/docs/adr/0010-rust-function-span-bound.md)
before merging.

## Repeat the checks

Use the [C1 lab setup](../C1_VALIDATION.md#staged-and-full-source-checks)
with a disposable checkout, isolated home and matching development
headers. For the headless build, create the parent directory under the
private account home. The parent process uses that directory to create
the staged account's home. The build and tests still run as a normal user.

```sh
work=$(mktemp -d "$HOME/hearthav-checks.XXXXXXXX")
TMPDIR="$work" python3 -IB HearthAV/packaging/check-source.py /path/to/headers --audit-s1
python3 -B -m unittest discover -s HearthAV/tests/docs -p 'test_*.py' -v
xvfb-run -a python3 -IB research/hearthproof_v1/gui/study_viewer.py --smoke
```

For the cache comparison, run `python3 -IB HearthAV/tools/gen_docs.py
--check --cache-path FILE` with a different empty destination per revision.
First add `--no-cache` and verify the graph digest. Populate the cache
with one normal call and verify the digest again. Time three new processes
per revision per block, alternating the starting revision across six
blocks. Keep the same CPU affinity for both sides.
