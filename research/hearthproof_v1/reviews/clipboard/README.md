# Clipboard review and line-boundary correction

This [follow-up](PLAN.md) separates performance work from a later
correctness finding. The original endpoints were `f930ee89` and
`4201d1f5`. All controls use inert public or synthetic strings.

| Independent review | Result on both revisions |
| --- | --- |
| [Law 4](law4/README.md) | All 43 public comparisons and 134 token spans agreed. The private helper met eight of nine hand labels. |
| [Law 5](law5/README.md) | The reviewer froze 18 pairs before reading the change. All 21 command and 15 other labels matched in both orders. |
| [Architecture](adr-review-clipboard-4201d1f5.md) | No blocker. The additional linear search needed a clearer bound. |

The [proposed decision](../../../../HearthAV/docs/adr/0009-hearthshell-literal-scanning.md)
and helper documentation were corrected in `42107a40`. That commit
changed no executable statements.

## Finding from the independent review

[Case 4](law4/cases.json) gave a false negative in a private same-line
test on both revisions. The public gate still selected the intended
second line. Python's regular expression start anchor refers to the
start of the string. Starting a search at the first command character
on a later line also excluded the whitespace needed by the alternative
in that expression. I reproduced the disagreement with and without
indentation. The original expected and observed results stay frozen.

In `b8de75e9` the command search includes the immediately preceding
whitespace when present. The comment check and line end limit stay in
place. Twelve previously failing subcases passed. The tests cover
indentation, split lines, comments and partial words. This correction
can affect the document veto on other inputs. Agreement on fixed
controls alone cannot establish equivalence for arbitrary text.

The [Law 4 recheck](law4/correction-b8de75e9.md) found nine of nine
helper labels correct. Only the fourth internal answer and its recorded
disagreement changed. The 43 public outputs and 134 spans stayed the
same. The [Law 5 recheck](law5/correction-b8de75e9.md) matched all
36 earlier outputs in both orders. The [ADR addendum](adr-review-b8de75e9.md)
distinguishes this repair from the timing work.

## Exact output comparison

The [checker](check.py) compares ordered, canonical JSON lines for the
complete decision, normalised text with notes, and extracted text with
status. The [receipt](timings.json) preserves per-group SHA-256 digests.
All **21,132** calls to each interface matched between `f930ee89` and
`4201d1f5`. The [corrected endpoint](correction.py) matched those
digests separately.

| Group | Inputs |
| --- | ---: |
| Five AM-23 cases and 4,995 [parser controls](../../history/parser_check.py) | 5,000 |
| Both sides of the [published text pairs](../law5_cases.py) | 504 |
| All three-line combinations of 24 fragments | 13,824 |
| Seeded runs of consecutive lines | 1,800 |
| Four unmodified H2b inputs | 4 |

Inputs count observations, including repeats. The first 5,000 input
and gate digests also match the [earlier reference](../../history/parser_reference.json).
The other groups check preservation. Their agreement adds no independent
labels or unseen evidence.

## H2b timing

Six alternating pairs used a fresh CPython 3.10.12 process per side,
restricted to logical CPUs 4 and 10 of one Linux host. The four calls
ran in the production test order. Imports, input preparation and output
hashing were outside the timed calls. Each cell gives the median in ms.
The final column counts elapsed times at or above the unchanged 150 ms
limit, out of six per side.

| Input | Elapsed before | Elapsed after | CPU before | CPU after | Misses |
| --- | ---: | ---: | ---: | ---: | ---: |
| Whitespace | 24.26 | 21.87 | 24.26 | 21.87 | 0 → 0 |
| Operators | 95.06 | 43.02 | 94.00 | 43.02 | 0 → 0 |
| Paths | 114.87 | 49.56 | 114.65 | 49.55 | 2 → 0 |
| Mixed scripts | 86.51 | 42.39 | 86.48 | 42.38 | 0 → 0 |

These results describe the original performance pair. The host had
other work in progress and the timings vary. The separate 250 ms alias
test includes translation. AM-23 measures five different inputs.
Neither is part of this table.

## Reproduction

From the repository root in a trusted full checkout, the first command
checks the recorded timings and repeats the output comparison. The
second reuses the independent workers for the correction and rechecks
the larger sample. Neither executes clipboard text. Use
`check.py --capture NEW_JSON` to collect a fresh set of timings.

```sh
review=research/hearthproof_v1/reviews/clipboard
python3 -IBS "$review/check.py" --replay
python3 -IBS "$review/correction.py"
python3 -IBS "$review/test_check.py"
```
