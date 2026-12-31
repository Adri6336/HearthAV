# HearthShell timing and historical controls

**The updated parser met the 100 ms target in all 12 candidate S1 runs in
the two planned comparisons.**
The median of six run maxima fell from 243.76 to 81.69 ms against the
immediately preceding product, a 66.5% reduction. The largest remaining cost
was the quoted input. The overall audit remains inconclusive.

CPU load matters. In a separate [workflow rehearsal](VALIDATION.md#rehearsing-a-later-phase)
at lower priority during package tests, the same updated runtime on both
sides missed 100 ms in three of 12 runs. None exceeded 250 ms.
[Repository validation](VALIDATION.md) also records the desktop layout
failures and the separate documentation timing experiments.

## Which comparison answers which question?

Each row is a separate [paired experiment](PROTOCOL.md) against
`d0c7636c` on Linux x86-64, Python 3.10.12 and GCC 11.4. Each side had
one S0 census, one separate RV-A-05 scanner control and six fresh S1
processes. The order alternated within each series. AM-23 uses the
slowest of the five existing cases in each process. The target, 250 ms
veto, one-second watchdog and input sizes were unchanged.

| Comparison | RV-A-05 | Median maximum, ms | Candidate range, ms | Median paired change, ms | Vetoes |
| --- | --- | ---: | ---: | ---: | ---: |
| [Immediate, b68164fa](archive/b68164fa9272-d0c7636c4603/comparison.json) | Pass → Pass | 243.76 → 81.69 | 80.11–89.58 | −159.83 | 1 → 0 |
| [Cumulative, 68b4324a](archive/68b4324a9787-d0c7636c4603/comparison.json) | Fail → Pass | 247.33 → 79.55 | 77.29–84.04 | −166.66 | 3 → 0 |

The immediate pair isolates the parser and gate work from the previous
[scanner fix](../../../HearthAV/docs/adr/0007-manual-http-call-evidence.md).
The cumulative pair includes both changes, plus earlier study work.
All twelve pre-change runs missed the 100 ms target. The [unchanged
product control](archive/68b4324a9787-e9a1c8d0cb37/comparison.json) also
showed a single veto, so a threshold crossing alone is weak evidence.
These are repeated measurements of five public cases on one host. They
cannot establish a field rate or cover the broader 299-input study.

An additional [test-only comparison](archive/d0c7636c4603-6a20a2f4f56c/comparison.json)
checked the checkout after a headless test repair. Only a drawer
fixture and two generated source references changed under `HearthAV/`.
The same runtime on each side gave medians of 80.19 and 81.21 ms. All
six runs per side met the target, RV-A-05 passed on both sides and the
28 non-timing S1 values matched. This separate control illustrates timing
variation. It adds no new parser implementation or independent input.

## Where time went

The [original probe](../../../HearthAV/tools/audit_lab/probes_langsec.py)
classifies a paste, parses it and sanitizes the display. The first timing
column is the median complete case time from the six immediate S1 pairs.
The other columns are medians from a separate [12-pair diagnostic](parser_profile.json).
All times are in milliseconds. Individual stage medians are not additive.

| Input | Whole case | Gate | Parse | Display |
| --- | ---: | ---: | ---: | ---: |
| Repeated quotes | 107.42 → 81.69 | 19.961 → 20.489 | 88.435 → 61.561 | 2.069 → 2.042 |
| Nested parentheses | 19.23 → 19.97 | 3.676 → 3.609 | 13.786 → 13.722 | 2.087 → 2.053 |
| Combining characters | 140.13 → 72.63 | 74.823 → 68.353 | 64.553 → 2.174 | 1.420 → 1.394 |
| Long slash run | 77.50 → 9.26 | 5.382 → 5.584 | 67.726 → 1.199 | 2.478 → 2.534 |
| Deep literal braces | 243.76 → 49.42 | 44.322 → 44.717 | 204.127 → 1.233 | 2.467 → 2.494 |

The old lexer and word parser walked long literal spans character by
character. A third pass tracked opening braces even where an expansion
was impossible. The [change](../../../HearthAV/docs/adr/0009-hearthshell-literal-scanning.md)
skips literal spans up to the next syntax decision, avoids unnecessary
brace scans and consumes adjacent quotes while keeping every syntax node.
The paste gate reuses repeated line checks within a single call and
retains counts and line order. No clipboard text is stored between calls.

The separate [H2b gate test](../../../HearthAV/tests/hearthshell/test_hearthshell_gate.py)
has a 150 ms limit for each of four inputs. In a supplementary check,
the median times for repeated operators, wrapped paths and mixed-script
lines fell from 250.24, 162.28 and 165.22 ms to 59.44, 91.60 and 73.99 ms.
The whitespace case took 18.09 and 16.07 ms. Each revision had eight
calls per input on one logical CPU in four-call groups, with the old,
new, new and old processes run in that order. The last decision digest
in each group agreed for each input. [Individual values](supplementary.json)
are separate from the S1 runs.

## Short commands

The existing AM-51 probe measures the 99th percentile of the warmed
clipboard gate on four inputs, with 300 measurements per run. The median
of the six estimates rose from 0.134 to 0.164 ms in the immediate pair,
and from 0.139 to 0.150 ms in the cumulative pair. All runs met the
40 ms limit on the upper confidence bound. The test-only control moved
from 0.162 to 0.156 ms with the same gate on both sides.

The benefit on long inputs did not carry over to a small exploratory
sample of 16 ordinary command strings. The three operations together
took a few microseconds longer in most pairs. All 24 workers produced
the same digest of the gate, tree and display output.

| Conditions | Median time per call, µs | Median within-pair change, µs | Slower pairs |
| --- | ---: | ---: | ---: |
| Concurrent package check | 186.41 → 191.42 | +6.65 | 5 of 6 |
| Separate run | 166.60 → 176.11 | +1.18 | 5 of 6 |

Each series used six alternating pairs of fresh Python processes on the
same logical CPU, comparing `b68164fa` with `d0c7636c`. Each worker made
one untimed pass to compare outputs, then repeated the 16 inputs in order
250 times. A call classifies the string, parses it and sanitizes it for
display. No command was executed. The [raw readings](short_commands.json)
include the loop, measured with `perf_counter_ns` and `process_time_ns`.
The table divides each elapsed time by 4,000 before computing medians.
Timing varied enough that the difference of medians and the median of
paired differences diverged. These observations do not estimate typical
end-user latency.

## What stayed the same

- The [pre-change fingerprints](parser_reference.json) match the input,
  gate result, parser tree and display output on 5,000 controls. These are
  five audit cases, 4,681 short strings, 252 syntax cases, 48 normalization
  cases and 14 budget cases. A [supplementary regression test](test_parser_check.py)
  checks decisions, command extraction and normalization on all 6,859
  ordered triples of 19 document lines.
- The [Unified host test](test_c1_compatibility.py) stages the 20 declared
  worker inputs from each revision. Only the parser and word module differ
  from the scanner repeat's worker pack. On both revisions the 10,371
  public replies, 885 static rows and 1,320 benchmark records match the
  [original streams](../../unified_threat_detection_v1/c1/evidence/commitment.json)
  byte for byte. This is a compatibility check. The public cases and static
  lowering do not establish general parser equivalence. It adds no guest
  boot, unseen case or new hypothesis decision.
- Both comparisons measured the same seven S0 metrics and 31 S1 metrics.
  S1 includes S0. All seven S0 values and 27 of 31 S1 values were unchanged.
  Alongside AM-23, the other variations were AM-51 tail timing, AM-65
  restore timing and AM-52 traced heap peak (624,106 → 623,898 bytes).
  Those three stayed within target. The traced peak is a proxy for memory
  use. Neither the host comparison nor this probe measures field impact.
- **AM-38 remained below target.** All 12 capability-bearing services
  declare `NoNewPrivileges=yes`, while only 10 declare
  `ProtectSystem=strict`. The scalar value of 1.0 measures the first
  condition. The target requires both. No service policy changed.
  All 12 candidate runs left 41 of 72 metrics unmeasured.

## Reproduce

Use the [workflow](README.md) for archival verification and fresh S1
capture. The archived stage profile can be regraded without running the
products. The last command also runs the original C1 tests and fresh
public worker comparisons in disposable directories.

```sh
study=research/hearthproof_v1/history
candidate=$(git rev-parse d0c7636c)
python3 -IBS "$study/parser_check.py" verify "$candidate" "$study/parser_profile.json"
python3 -IB -m unittest discover -s "$study" -v
```

To collect another diagnostic, replace `verify` with `capture` and use a
new file in private scratch storage. Use a quiet host and the same
trusted-build precautions as the [paired collector](README.md).
The original timings remain fixed in Git.
