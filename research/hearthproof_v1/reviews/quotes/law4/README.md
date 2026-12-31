# Independent Law 4 review of adjacent single quotes

**ACCEPT for the behavior tested in ADR 0013.** I compared
`b8de75e9e2499ec41856c4c77099b188c9fd58ab` with
`56085b3675fb73fa9a70339d38ff4d462c453e2f` on 31 December 2026 UTC.
I reviewed the frozen code independently and fixed the [source-informed
cases](cases.json) before execution. Only `hearthshell_words.py` changed
among the four exported modules.

Five run lengths combined with five tails cover complete pairs, literal
text, multiline quotes followed by a variable, and two unmatched endings.
Eight more cases cover single delimiters, neighboring quoted words, escapes,
other quotation styles and separated runs.

- All 33 complete parse trees agreed across revisions and between text
  and UTF-8 input. All 147 non-EOF tokens matched expected values, kinds,
  character offsets and line numbers. Comments and EOF locations agreed.
- All 389 single-quoted parts matched the expected order and text. Each
  part had separate identity within its word and across independent
  decomposition. Editing one node per case changed only that node.
- The 11 unmatched inputs each reported `UNCLOSED_SINGLE_QUOTE` once.
  The remaining 22 were clean. No case exhausted a parser budget.
- Across the 25 runs with generated tails, the shared scanner made 370
  calls to `str.find` for quotes before and 15 after, in each of its two
  modes. The [receipt](results.json) stores these counts in order, first
  without emitting parts and then with emission. This counts searches only.

## Reproduction

The [replay](review.py) stages local Git blobs in separate temporary
directories. It compares complete trees before retaining digests. Token
spans use zero-based starts, exclusive ends and one-based line numbers.
No sample text was executed. These small controls provide no timing or
maximum-input evidence.

From a Linux repository root containing both commits, set `review` to
this directory. Two runs produced byte-identical results on Python 3.10.12.

```sh
(cd "$review" && sha256sum -c SHA256SUMS)
out=$(mktemp -d)
TMPDIR="$out" python3 -IBS "$review/review.py" > "$out/results.json"
cmp "$out/results.json" "$review/results.json"
```
