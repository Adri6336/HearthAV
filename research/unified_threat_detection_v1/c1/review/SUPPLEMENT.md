# C1 · Independent review of the repeat after RV-A-05

30 December 2026 UTC. **ACCEPT the repeated public results for H8 and
H9 under the [original decision](DECISION.md).** The additional records
show compatibility on the same cases. They add no unseen examples or
evidence of improved speed. The C0 reserve remained closed.

## Sources and outputs

The reviewer compared [the first commitment](../evidence/commitment.json)
at `6805247c` against [the new manifest](../postfix/manifest.json) and
records from `1e97e936` as integrated at `21eb97e7`. Git blob digests
matched the registered production, adapter and harness sources. The
scanner baseline moved from `46fcaa8e` to `955ad162` and the repeat
driver was frozen at `8f3dcf66`. Among 18 production dependencies and
20 staged paths, only `hearthprobe_acg.py` and `hearthprobe_acg_rules.py`
changed. Both match the independently reviewed `2d244aa6` bytes.

For each of the two host Direct, two guest Direct and two guest Phase-2
records, the public input and all three output digests match the originals.
The reviewer hashed the original streams directly. The repeat stores
measurements and digests alongside those same committed bytes.

| Original stream | SHA-256 matched in all six records |
| --- | --- |
| 10,371 public replies | `6e3c96f283cf5ec71c890f36ac08c74d2a49f58a1620a8f892c8b32f98953719` |
| 885 static comparisons | `a747463ec6ba52026505d5f9189aa62c601482acb65d7872df3c44a1c1b1c674` |
| Benchmark corpus | `7dccc7b70ed266d0461c4a6099716f54a55e0abe65d476779eb6d336a06c76e9` |

A separate reviewer replay lowered the 885 supported public programs
with an iterative tree walk and parsed the resulting inert syntax. Two
fresh processes per scanner revision, `46fcaa8e` and `2d244aa6`, produced
identical 270,098-byte static streams including the shell view, ACG
predicates and public ACG return. No fixture was executed. The comparison
to the effect oracle covers the shell and read/write predicates only.
The public ACG return supplies no general effect-set contract.

## Timing and proof receipts

Using the raw records, the reviewer recomputed all 72 [batch rows](../postfix/latency.csv)
and 30 [public API rows](../postfix/public.csv), including counts,
nearest-rank percentiles, maxima, group RSS or API totals. All matched.
Removing ten warmups from each group excluded 720 batches. All 7,200
remaining batches were below 250 ms.

| Maximum measured batch in ms | Original | Repeat |
| --- | ---: | ---: |
| Host Direct | 84.133312 | 37.682941 |
| Guest Direct | 50.493554 | 31.956205 |
| Guest Phase-2 | 46.100963 | 27.047625 |

The campaigns ran under different loads. These values measure synthetic
adapter batches and do not isolate scanner performance. Both boot records
and the Phase-2 status fields passed the [original consistency checks](campaign_review.py).
Guest identity and confinement remain operator evidence. The reviewer did
not start additional guests.

The [shared checker](../proofs/verify.py) change at `0fced9de` accounts
for safe opaque dependencies with a type and value, while requiring
the target names to denote theorems. Comparing the [original receipt](../proofs/receipt.json)
and [second receipt](../proofs/receipt-v2.json) showed only a changed
driver hash. The 14 propositions, 769 declarations and 1,917,809-byte
export are unchanged. The [deductive limits](DEDUCTIVE_REVIEW.md)
continue to apply. Python refinement, production sensing and H10–H14
remain outside this result.
