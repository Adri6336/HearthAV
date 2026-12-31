# Law 5 clipboard recheck

**Pass for 36 independent texts.** I compared
`f930ee890e415bba4515bedb4c6c2a143cd19fdd` with
`4201d1f56537e45b7e04c76ade87e00f8cad7ef2` through four public Python
functions. I froze the [18 pairs and expected outcomes](sample.json)
before examining this change or running either revision. I knew the
earlier public interface and the requested test categories. The sample
SHA-256 is `e70a0447f8711fb21c94f54da5e68d574460a9f95bac846c16eda0433e50708c`.

* Both revisions recognized all 21 expected command pastes and left
  the other 15 unclassified as commands. The boolean predicate agreed.
* Five pairs produced the same normalized text within each pair. Four
  inputs checked exact extraction, including every repeated line in order.
* Across revisions every full decision, normalization note, normalized
  string, extracted segment, extraction status and boolean agreed.
  Reversing input order in fresh processes preserved every output.

Thirty-four texts contained repeated lines. The sample includes empty
lines, prompt changes, delimiters, tables, Unicode spaces, quotes, dashes
and multilingual prose. A separate post-run screen found no exact matches
against 680 earlier reviewer input hashes or 2,709 distinct string constants
from 17 candidate HearthShell test files. It cannot exclude shared patterns
or dynamically generated examples.

The longest text was 1,516 UTF-8 bytes. This small synthetic sample
supports output parity only. It cannot establish timing, field accuracy
or desktop integration. No live clipboard was accessed and no input was
executed.

The [runner](replay.py) exports both pinned sources and compares the
[receipt](results.json). Run from the repository root with both commits
available locally.

```sh
python3 -IBS research/hearthproof_v1/reviews/clipboard/law5/replay.py --verify
```
