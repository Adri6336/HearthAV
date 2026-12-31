# Independent ADR 0009 follow-up on clipboard line boundaries

31 December 2026 UTC · Static review of `4201d1f56537e45b7e04c76ade87e00f8cad7ef2` through `b8de75e9e2499ec41856c4c77099b188c9fd58ab`

**Disposition.** No architectural blocker or new ADR trigger. Proposed ADR 0009 now distinguishes the performance work from the intentional correction. The helper documentation accounts for the whole-text precheck and the subsequent line searches.

**Law 4 finding.** Both earlier revisions missed helper label 4 while the public gate selected the expected second line. The corrected command search includes at most one preceding whitespace character after the comment check. This restores the first token boundary. Both searches retain the line end, and the second begins after the command. The new tests cover position, indentation, comments, split lines, word boundaries and the public result. The correction can change a document veto on other inputs.

**Evidence.** The 43 Law 4 comparisons and 36 Law 5 texts cover `f930ee89` against `4201d1f5`. The receipt preserves the original finding that eight of nine helper labels matched. Confirm all nine labels and recheck public outputs on the corrected revision separately. I inspected frozen source, tests and receipts. I ran no tests or timings and make no claim of general equivalence or speedup.
