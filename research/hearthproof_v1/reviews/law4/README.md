# Independent Law 4 review of HearthShell and Rust metrics

**ACCEPT for behavior preservation and the six archived comparisons on this freeze.**

I compared baseline `b68164fa9272130dcae3da68a985ad665012b973` with candidate
`6041cee670ec769768b95f9844b3054f9e5d0e89` on 31 December 2026 UTC. I had no
implementation role. I read the code, engineering contract and ADRs 0009 and
0010, then fixed the [inputs](controls.py) and [inventory](inventory.json)
before running either revision. These are source-informed controls. The
freeze was recorded in the review session, without a separate Git commit.
I used temporary copies of the named Git blobs and isolated Python 3.10.12
processes. All shell strings were inert data.

## Functional review

| Check | Result on both sides |
| --- | --- |
| 1,583 new shell inputs | Zero paired differences in lexer tokens and offsets, diagnostics, tree, gate decision, normalization, extraction, boolean classification or display |
| 109 new Rust snippets | Zero paired differences. All 564 independent checks of function spans and metrics passed |
| 222 Rust workspace files | Identical per-file and uncached workspace results, including 42 long functions |
| Previously published cases | Reproduced all 5,000 reference outputs and the separate 16-command output digest |

The new shell inputs had zero exact SHA-256 overlaps with the 5,000
reference cases, 6,859 three-line documents or 16 short commands. I used
the three-line set for overlap checking only. [Functional results](functional.json)
preserve group digests and every mismatch with the independent expectations.

**One expectation missed on both revisions.** Of 299 shell checks, 298
passed. I expected the word budget to trigger above 2,048 words. Both
versions append word 2,048 and immediately flag `MAX_CMD_WORDS_EXCEEDED`.
The behavior is unchanged. Preserve this distinction when documenting the
limit.

The lexer stops where its existing word loop makes a syntax decision.
The brace shortcut requires punctuation that every recognized expansion
already needs. Adjacent quotes retain empty parts. Prompt reuse still feeds
each line to the join logic, and source hits retain their multiplicity.
For Rust, the indexed file length bounds every inclusive function span.
Equality still reaches the scanner. The early return affects only the
long-function list.

## Evidence review

I [recalculated](accounting.py) the [archived summaries](accounting.json)
from 12 S0 and 72 S1 bundles. All six source pairs matched their committed
records, original publication bytes, acquisition schedules, detail hashes,
bundle hashes, per-metric summaries, verdicts and review flags. The two
earlier scanner failures for H1 and H5a remain visible. Every S1 bundle
left 41 metrics unmeasured and missed AM-38.

The immediate parser comparison ends at
`d0c7636c46030d3334698098db47e3fb68020bca`, whose runtime source tree
matches the candidate. Its AM-23 median fell from 243.76 to 81.69 ms.
Each short-command series also had five slower pairs out of six. Those
figures come from the archive. I did not repeat live timing, native builds,
scanner runs, GTK, guest or deployment tests. The review assumes trusted
local Git history and host measurements. It grants no field efficacy,
general parser equivalence, release approval or new hypothesis credit.

## Reproduce

From the repository root, set `review` to the directory containing this
file and use a private temporary directory. A full local Git history is
required. The functional command reports paired differences separately
from the absolute expectations. Compare the receipts to retain both.

```sh
out=$(mktemp -d)
TMPDIR="$out" python3 -IBS "$review/controls.py" > "$out/inventory.json"
TMPDIR="$out" python3 -IBS "$review/review.py" > "$out/functional.json"
TMPDIR="$out" python3 -IBS "$review/accounting.py" > "$out/accounting.json"
for file in inventory.json functional.json accounting.json; do
    cmp "$out/$file" "$review/$file" || exit 1
done
```
