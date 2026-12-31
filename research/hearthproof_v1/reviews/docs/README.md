# Documentation checks and contract invalidation

The budget remains the median of three new warm processes at **500 ms**
in [test_arch_fitness.py](../../../../HearthAV/tests/docs/test_arch_fitness.py).
No successful run of the entire documentation check is cached. This work
is scoped to [ADR 0012](../../../../HearthAV/docs/adr/0012-documentation-warm-check.md).

## Independent reviews

| Scope | Results | Limit |
| --- | --- | --- |
| [Law 4](law4/README.md), `28cd3782` to `e96df52d` | The two revisions agreed across 51 graph, link, contract and validation controls. | A stub measured how often the checker ran. |
| [Law 5](docs_review.md), same pair | Matched reordered shipments, source discovery, Markdown targets and ABI link rendering. | Synthetic fixtures, separate from timing. |
| [ADR finding](adr-review-0012-e96df52d.md) | All nine output edits caused drift errors. Two same-size edits to live enum files incorrectly passed the warm check in both revisions. | Earlier success covered the wrong source set. |
| [Law 4 correction](correction/README.md), `e96df52d` to `90e999cb` | Ten edits matched direct diagnostics. Five missing relocated sources were rejected. | Real checker on small synthetic contracts without C compilation. |
| [Law 5 correction](law5-contract-check-90e999cb.md), same pair | Six edits and six removals of relocated Python inputs were rejected. | No timing or C compilation. |
| [ADR recheck](adr-review-0012-90e999cb.md) | All 75 observed text inputs covered. Both edits failed with both old and updated caches. | This does not identify the compiler beyond its availability. |

The reviewers also identified a missing literal file that stopped
generation with a traceback. In `b966b865` the wrapper returns an error
naming the missing input. The [regression tests](../../../../HearthAV/tests/docs/test_contracts.py)
now compare live checker reads with the digest inputs and exercise a
missing literal dependency, moved sources and same-size, same-mtime edits.
The independent reports preserve the behavior at their original commits.

## Initial timings under concurrent load

[First measurement](timings.json) compared `28cd3782` with `e96df52d`.
Both cold and fill runs passed. Each of six alternating blocks took the
median of three fresh processes per side. All six candidate medians were
lower. The baseline met the budget in zero blocks and the candidate in
three. Median of block medians fell from 665.81 to 568.14 ms. This run
overlapped the staged integration tests. It predates the contract fix.
Earlier development runs under load also produced warm observations
of 955, 804, 559, 520 and 603 ms. Those exploratory measurements are
separate from the paired observations.

To check the recorded observations without retiming, run
`python3 -IBS research/hearthproof_v1/reviews/docs/measure.py` from a
full checkout. A replay of observations only checks consistency.
Repeated runs on a different or loaded host can have different latencies.
