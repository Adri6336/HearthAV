# Law 5 recheck of adjacent single quotes

**Pass for all 28 hand-labelled public syntax trees.** I compared
`b8de75e9e2499ec41856c4c77099b188c9fd58ab` with
`56085b3675fb73fa9a70339d38ff4d462c453e2f`. I knew the earlier parser
interface and the topic. I froze the [inputs and labels](inputs.json)
before reading the new changes or running either revision. The SHA-256 was
`d4fb9ef4a2a6b0c164d0f0c93cb4ab05432692cdf654270bb135ab2f276a3e7c`.
No label changed.

Each revision matched every expected `parse_bash(...).to_dict()` field for
text in forward order and UTF-8 bytes in reverse order. All eight unclosed
quotes produced the expected diagnostic. Three comments retained their
text, line and offset, including after Unicode and multiline values.
The 98 labelled argument parts included 53 empty single-quoted parts.
The samples also cover mixed quotes, repeated delimiters, literal punctuation,
whitespace and composed and decomposed accents.

After reading ADR 0013, I separately checked object identity on the same
28 text inputs. For `parts = tree.statements[0].words[1].parts`, each
revision satisfied `len({id(p) for p in parts}) == len(parts)` in every
case. This supplementary observation is outside the serialized receipt.

No full input matched the earlier 680 reviewer hashes or 2,731 distinct
string constants in 17 candidate HearthShell test files. Two raw arguments
matched constants. These screens miss constructed cases and shared grammar.
The longest input was 44 UTF-8 bytes. This review makes no timing,
resource-limit or general shell-correctness claim.

The [runner](replay.py) checks the [receipt](results.json) in fresh Git
exports. Inputs are parsed as inert data. Run from the repository root.

```sh
python3 -IBS research/hearthproof_v1/reviews/quotes/law5/replay.py --verify
```
