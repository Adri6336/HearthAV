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

For a separate correction, include only the immediately preceding
whitespace in the command search when present. Preserve the comment
check and the line end limit. Require all nine helper labels, positive
checks with different indentation, and negative checks for split lines,
comments and word-internal matches. Recheck the public outputs separately
and use the corrected version in the integrated source comparison.
This change can affect the document veto on other inputs. Agreement on
fixed controls alone cannot establish equivalence for arbitrary text.
