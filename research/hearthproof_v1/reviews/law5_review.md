# Law 5 independent functional review of ADRs 0009 and 0010

**Pass for output parity on these 340 pairs.** Baseline
`b68164fa9272130dcae3da68a985ad665012b973` and candidate
`6041cee670ec769768b95f9844b3054f9e5d0e89` agreed on all 680 distinct
inputs. Every output was stable on a second pass in reverse order.
Both revisions passed all 129 pair-specific expectations.

| Frozen inputs | Comparison | Result |
| --- | --- | --- |
| 144 literal pairs, 36 syntax contexts, 4 budget pairs and 68 clipboard pairs | Full public AST including diagnostics and comments, UTF-8 versus text, standalone lexer offsets and tokens, gate verdicts, normalization notes, extracted segments and display text | 504/504 matched across revisions |
| 80 span pairs and 8 source-ending pairs | Complete Rust metric records and custom span results with and without a supplied brace map | 176/176 matched across revisions |

The twins actually changed the AST in 247 of 252 text pairs, the gate
record in 238 and the metric record in all 88 Rust pairs. The independent
expectations covered empty quotes, byte limits, repeated prompts and
source lines, line order, formatting, tables and equations. For Rust,
generated functions moved from one line below to exactly 4, 19, 73, 300
or 321 lines. I checked inclusive spans, function names and exact lines
both at each chosen threshold and at the 300-line production threshold.

## Independence and limits

I read the implementation and ADRs first. I froze the [generator](law5_cases.py)
and [input and expectation hashes](law5_inputs.tsv) before opening developer
test bodies or running either revision. The manifest SHA-256 is
`259047001d15611b5e473a28cc17a19dd344c442fc5dba3a4c7044d60b9312fe`.
The reviewer fixtures are now public regression material.

No exact input matched the candidate's 5,000 verified historical controls,
16 short commands, 222 workspace Rust sources or 7,183 static string
constants across 29 HearthShell and documentation test files.
Trimming, Unicode NFKC normalization and replacing each run of word
characters with a single marker gave 495 distinct patterns. Six patterns
representing 20 inputs also occurred among test constants or short
commands. The screen cannot exclude shared grammar, semantic similarity
or overlap with other dynamically generated test data.

This review measures selected synthetic outputs. Two versions can share
an error. It establishes neither latency nor field performance and gives
no efficacy, release or security sign-off. It used no live clipboard,
services or native workers. Fixture contents stayed inert.

## Reproduce

Run from the repository root with both commits available locally.

```sh
python3 -IBS research/hearthproof_v1/reviews/law5_review.py --verify
```

The [runner](law5_review.py) exports pinned files into private scratch
storage, verifies the manifest and executes four fresh Python processes
in baseline, candidate, reversed candidate, reversed baseline order.
It compares the [recorded results](law5_results.json) including per-stage
digests and reports the Python versions separately. Omit `--verify` to
print a new receipt.
