# Follow-up on quote processing

31 December 2026 UTC · Registered after the
[clipboard audit](../../history/archive/f930ee890e41-4201d1f56537/comparison.json)
and exploratory profiling, before the change to quote processing.

The earlier clipboard-only comparison retained RV-A-05 on both sides.
The S1 median of AM-23 maxima was 111.20 ms before and 107.07 ms after.
The 100 ms target was missed in four and three runs respectively. The
after side lost two paired targets in blocks 3 and 6. No run triggered
the 250 ms veto. The quote case accounted for every later miss.
These measurements stay in the archive with their review flag.

The lexer and word parser both walk the same quote spans. A diagnostic
run found 96,000 separate string searches for 48,000 adjacent empty
quoted parts. Look for a general reduction in the number of searches.
Preserve every node, including empty parts and an unmatched final
quote. Do not share mutable nodes. Keep grammar, diagnostics, offsets,
byte limits and time limits fixed.

* Compare the next committed change with
  `b8de75e9e2499ec41856c4c77099b188c9fd58ab` under the
  [historical protocol](../../history/PROTOCOL.md). Preserve every
  observation, target miss and veto. Keep the integrated comparison
  against `6041cee6` separate.
* Reuse [parser_check.py](../../history/parser_check.py) unchanged,
  with its original `b68164fa` anchor. Require full output agreement
  on all 5,000 controls. Keep its 12 pairs of diagnostic stage timings
  distinct from the six complete S1 pairs.
* Test even and odd runs in context, including escapes, following syntax,
  newlines and unmatched tails. Require distinct objects, exact token
  spans, complete parse trees and identical anomaly reporting. Seek
  independent Law 4, Law 5 and ADR review.
* These are previously published inputs on one host. This additional
  maintenance work cannot retroactively change any hypothesis decision.
