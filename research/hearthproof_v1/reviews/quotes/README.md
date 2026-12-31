# Empty quoted parts

The [registered comparison](PLAN.md) isolates `b8de75e9` to `56085b36`.
A long run of single quotes used to require a separate delimiter
search for each empty part in both passes. [ADR 0013](../../../../HearthAV/docs/adr/0013-adjacent-single-quotes.md)
describes how the scanner handles pairs while keeping each syntax node
independent. All 300 HearthShell tests passed on the candidate in an
isolated checkout with GTK, a local ClamAV database and private loopback.

## Independent review

* [Law 4](law4/README.md) checked 33 examples, 147 token spans,
  389 single-quoted parts and 11 missing-quote diagnostics. Editing
  one node left the other parts unchanged. Over the 25 scanner cases,
  calls to the single-quote search fell from 370 to 15 in each mode.
* [Law 5](law5/README.md) checked 28 independently labelled inputs as
  text and UTF-8 bytes, including eight unclosed quotes and three
  comment positions. Both revisions matched all labels.
* The [architecture review](adr-review-0013-56085b36.md) confirmed
  the Tier 3 scope and found no blocker. The decision remains proposed.

## Six full audit pairs

In the [immediate comparison](../../history/archive/b8de75e9e249-56085b3675fb/comparison.json)
both scanner controls passed. The median AM-23 maximum fell from
91.37 to 56.68 ms. The median within-pair change was −33.63 ms.
The 100 ms target was missed in baseline blocks 1 and 6. The candidate
missed it in block 5, where the quoted input took 102.56 ms. This is
a lost paired target. The review flag remains. No veto occurred.
The overall 72-metric verdict was inconclusive for all six candidate runs.

## Separate 12-pair diagnostic

[Stage timings and fingerprints](parser_profile.json) use the unchanged
[diagnostic](../../history/parser_check.py) and its original baseline
`b68164fa`. These medians include the earlier lexer and gate changes.
The five input groups covering 5,000 cases retained their input,
classification, full parse tree and display digests. Times are in ms.
Do not add stage medians or substitute them for complete case timings.

| Input | Gate | Parse | Display |
| --- | ---: | ---: | ---: |
| Quotes | 22.622 → 22.764 | 99.005 → 27.611 | 2.118 → 2.073 |
| Parentheses | 3.837 → 4.040 | 15.188 → 15.028 | 2.092 → 2.336 |
| Combining marks | 80.420 → 49.168 | 71.187 → 2.496 | 1.461 → 1.506 |
| Slashes | 5.638 → 5.642 | 76.956 → 1.301 | 2.843 → 2.866 |
| Braces | 47.474 → 46.752 | 243.984 → 1.187 | 3.065 → 2.629 |

Fresh processes ran on one shared Linux host. Timing depends on
concurrent work. The controls are public. No field rate follows from
this comparison. To reproduce the diagnostic grade without retiming,
run the following in a full checkout.

```sh
study=research/hearthproof_v1
python3 -IBS "$study/history/parser_check.py" verify \
  56085b3675fb73fa9a70339d38ff4d462c453e2f \
  "$study/reviews/quotes/parser_profile.json"
```
