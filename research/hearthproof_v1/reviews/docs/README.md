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
| [Law 4 follow-up](final-law4/README.md), `90e999cb` to `f930ee89` | All 47 AST sites, 25 ordered references, 12 complexity examples and 80 report strings matched. Missing literal dependencies produced named errors. | Synthetic inputs and local checks. |
| [Law 5 follow-up](final-law5/law5-followup-f930ee89.md), same pair | Eight import cases, four complexity checks and 70 report strings passed. Both missing-file checks named the input. | Recheck of public fixtures. |
| [ADR follow-up](adr-review-0012-f930ee89.md) | The breadth-first walk preserves import ordering and lexical ancestry. No architectural blocker found. | Static review. |

The reviewers also identified a missing literal file that stopped
generation with a traceback. In `b966b865` the wrapper returns an error
naming the missing input. The [regression tests](../../../../HearthAV/tests/docs/test_contracts.py)
now compare live checker reads with the digest inputs and exercise a
missing literal dependency, moved sources and same-size, same-mtime edits.
The independent reports preserve the behavior at their original commits.

## Initial timings under concurrent load

[First measurement](initial.json) compared `28cd3782` with `e96df52d`.
Both cold and fill runs passed. Each of six alternating blocks took the
median of three fresh processes per side. All six candidate medians were
lower. The baseline met the budget in zero blocks and the candidate in
three. Median of block medians fell from 665.81 to 568.14 ms. This run
overlapped the staged integration tests. It predates the contract fix.
Earlier development runs under load also produced warm observations
of 955, 804, 559, 520 and 603 ms. Those exploratory measurements are
separate from the paired observations.

## Cold checks and second measurement

During full discovery on `90e999cb`, the default cache was empty and
the separate drift check exceeded its 30 second timeout. The three
warm observations in the fitness test were 580.06, 556.48 and 580.50 ms.
The cold path parsed Python references by traversing the same trees
several times. In `f930ee89` one breadth-first pass builds the import
sites and parent map. The complexity walkers skip leaves that cannot
contain decisions. The paired measurements below include cold runs
and a cache fill for each revision. Both are independent of the
500 ms budget for a warm process.

This [second measurement](timings.json) used CPython 3.10.12 and the
same two logical CPUs (4 and 10) on a shared Linux host. The cold
command used `--no-cache` and left no cache file. The next call filled
an empty cache. Each invocation checked all generated files. Each block
then took three new processes per side. CPU time below measures child
processes, including system time.

| Revision | Cold, s | Fill, s | Median of warm elapsed medians, ms | Median of warm CPU medians, ms | Blocks ≤ 500 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| `28cd3782` | 39.239 | 31.385 | 660.19 | 656.11 | 0/6 |
| `f930ee89` | 18.513 | 20.877 | 509.48 | 505.56 | 2/6 |

All six warm block medians improved. Four remained above budget. Elapsed
medians ranged from 462.38 to 688.29 ms on the candidate. Each cold
and fill value is a single observation. Both commits predate the later
clipboard changes. The two revisions were measured in separate clean
checkouts with different cache files. Other host activity varied.

## Shared inventory

The [follow-up plan](INVENTORY_PLAN.md) uses the implementation at
`56085b36` as the immediate source baseline. The generator there
matches `f930ee89`. [ADR 0014](../../../../HearthAV/docs/adr/0014-source-discovery.md)
describes the shared walk. The [third measurement](inventory.json)
used the same host, Python, logical CPUs, process order and budget.

| Revision | Cold, s | Fill, s | Median of warm elapsed medians, ms | Median of warm CPU medians, ms | Blocks ≤ 500 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| `56085b36` | 25.083 | 21.325 | 488.28 | 487.29 | 4/6 |
| `341baea9` | 23.002 | 24.190 | 467.50 | 466.37 | 4/6 |

The candidate had a lower median in five of six blocks. Both sides
missed in block 1. The candidate also missed in block 3, at 511.30 ms.
Block 1 took 630.79 ms on the candidate. The third experiment does
not establish reliable timing under arbitrary load. Use comparisons
within a measurement, since the host workload varied across runs.

The [Law 4 review](inventory-law4/README.md) found one source walk
instead of five, reuse of all 57 baseline entries, complete reads
under three different short-read limits and identical public outputs
in six states. Both implementations retained unused unit records after
moves or removals. Neither listed an absent service. The [Law 5 review](inventory-law5/README.md)
matched all six independently labelled states in both cache modes.
The [ADR review](adr-review-0014-341baea9.md) also checked the updated
measurement code and its binding to the two historical runners.

The dependency graph and its Markdown table changed one import location
from line 17 to line 16 in `extract_trust.py`. The [cross-check](cross_check.py)
ran each generator without caching against the other source tree.
Both verified all seven ledgers and both manifests. The two trees
retained all 18 original byte sequences. The checks covered 4,321 and
4,327 local links respectively, with no broken links.

## Retiring removed entries

At `66a5c76e`, the [Law 4 recheck](inventory-law4/retention-66a5c76e.md)
found zero stale service records after moves, edits and deletion. It
also exercised IPC and Python symbol removal. All 57 original records
matched after cleaning up the fixture. The [Law 5 recheck](inventory-law5/retention-66a5c76e.md)
reproduced the six public outputs independently. That worker bypasses
the pruning paths. The [architecture review](adr-review-retention-66a5c76e.md)
found no blocker and confined the earlier timings to their measured revisions.

## Integrated confirmation

The [confirmation plan](INTEGRATION_PLAN.md) covers the complete
branch from `6041cee6` to `71fc4e45`. The new invariant check follows
the shared open flags to both readers. A separate architecture review
checked that the rule remains blocking, the old optional field had no
other users and the runner matched the registration. The structural
check supplements the tests that actually open the files.

The [raw results](integration.json) include the registered runner
digest and the recorded affinity of CPUs 4 and 10. The capture
completed in one attempt. Both revision-specific graphs matched Git.
The warm cache bytes stayed unchanged on each side.

| Measurement | 6041cee6 | 71fc4e45 |
| --- | ---: | ---: |
| Uncached, seconds | 36.74 | 17.65 |
| Empty cache fill, seconds | 40.82 | 19.53 |
| Median of six wall time medians, ms | 538.96 | 416.00 |
| Median of six CPU time medians, ms | 538.25 | 415.07 |
| Blocks within 500 ms | 0/6 | 6/6 |
| Individual processes within 500 ms | 0/18 | 17/18 |

| Block | Order | Before, ms | After, ms |
| ---: | --- | ---: | ---: |
| 1 | AB | 541.49 | 407.34 |
| 2 | BA | 551.41 | 411.57 |
| 3 | AB | 518.43 | 426.33 |
| 4 | BA | 530.50 | 420.44 |
| 5 | AB | 536.43 | 402.85 |
| 6 | BA | 801.69 | 436.73 |

Each cell is the median of three fresh processes. The slowest candidate
process took 625.23 ms. The repository budget applies to the median of
three. This comparison includes changes to both the checker and its inputs.
The earlier misses under load remain relevant to wall time variability.

## Reproduction

To check all four sets of observations without retiming, run
`python3 -IBS research/hearthproof_v1/reviews/docs/measure.py` from a
full checkout. A replay of observations only checks consistency.
Repeated runs on a different or loaded host can have different latencies.
The default command expects `initial.json`, `timings.json`,
`inventory.json` and `integration.json` beside the runner. For the
opposite-generator check, use the clean inventory pair `56085b36` and
`341baea9`. For the integrated comparison, supply clean, separate
checkouts of `6041cee6` and `71fc4e45` in that order. Choose a fresh
output filename outside both trees. To recapture the earlier inventory
timing, use the runner at `5328d0d8` with the inventory pair.

```sh
review=research/hearthproof_v1/reviews/docs
python3 -IBS "$review/test_measure.py"
python3 -IBS "$review/cross_check.py" "$inventory_before" "$inventory_after"
taskset -c 4,10 python3 -IBS "$review/measure.py" --capture "$before" "$after" "$output"
```
