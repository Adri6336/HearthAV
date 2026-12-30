# HearthProof v1 · C0 and H1 decision

30 December 2026 UTC · `codex/hearthproof-unified-c0-h1` · baseline `68b4324a`

**Accept H1 within the registered scope.** The [gate](../../HearthAV/tools/hearthproof.py) checks the two exact [reviewer statements](../../HearthAV/proofs/specs/H1/Challenge.lean). The [implementation](../../HearthAV/proofs/solutions/H1/Main.lean) proves a response cannot satisfy the stated policy without a supported current witness, and a supported witness survives an expansion of availability under a fixed predicate. These are conditional statements. No deployment satisfies their premises solely by passing this check.

**Accept H5a as a replication of a counterexample.** The unrestricted mean-one claim for the tested helper fails. The scanner revision preserved both helper bodies. The [exact result](replication/README.md) holds on both pins. H5b and H5c remain proposed. The architecture decision is [proposed ADR-0006](../../HearthAV/docs/adr/0006-hearthproof-verification-boundary.md). The scanner change already uses ADR-0005.

**Release review remains open.** [RV-A-05](VALIDATION.md#scanner-handoff) passed on the pre-merge revision and failed on the scanner merge and this branch. The [wider checks](VALIDATION.md#wider-python-suite) describe all ten reproduced Python failures or errors and the separate native assertion. The study did not modify the scanner.

## H1 acceptance record

| [Registered requirement](DEFENSE_METRICS_SPEC.md) | Outcome | Evidence |
| --- | --- | --- |
| Independent, fixed challenge and permitted axioms | Two dependent polymorphic goals. The challenge and comparator contract are byte-identical to `8ca5bca8`. | [Challenge lock](redteam/pa/challenge.lock.json) |
| Reject every P-A negative and at least 20 in total | **32/32**. Seven integrity checks, nineteen syntax-policy checks and six comparator statement mismatches. | [Scored inputs](benchmarks/pa.json) |
| Lower endpoint ≥ 83.2% | **89.11%** from `0.025^(1/32)`. Purposive, related cases limit population interpretation. | [Scoring code](benchmarks/score_pa.py) |
| Zero rejections of ten valid controls | **10/10 accepted**. Six kernels plus a standalone import of a freshly exported solution for each. | [Final review](redteam/review/README.md) |
| Independent replay | **75/75 expected dispositions** including the same public 42, sixteen further pairs and one reference. All 27 accepted inputs had distinct export digests. No submission was inconclusive. | [Independent rows](redteam/review/683e7873.jsonl) |
| No stale cache or partial replay credit | A real 14,584-byte `.olean` was refused. Twelve incomplete exports failed the combined check. | [Guest and cache record](benchmarks/kvm.json) · [Inventory probes](redteam/review/exports-683e7873.jsonl) |
| Zero privileged growth and unchanged shipping closure | **147,461 → 147,461 lines**. All five editions retain the same manifest. | [Before](benchmarks/before.json) · [After](benchmarks/after.json) |
| Warm S0 p99 ≤ 1,000 ms | **168.91 → 165.19 ms**. Three warm-ups and 100 counted CLI processes per condition. This comparison establishes budget compliance only. | [Timing method](benchmarks/audit_cost.py) |
| Architecture, contracts, generated docs and S0 | Passed. The integration run passed all 170 docs tests. S0 measured seven metrics. The 72-metric verdict remains `EPISTEMICALLY_INCONCLUSIVE`. | [Tier 3 review](redteam/review/README.md#independent-tier-3-review-of-proposed-adr-0006) · [Verification notes](VALIDATION.md) |

## What changed after independent review

1. At `18f5f4b6` the proof submissions passed, but 60 of 65 deliberately incomplete checker reports still received a definitive outcome. [The first results](benchmarks/pa-18f5f4b6.json) are preserved. The reviewer requested revision. These in-memory transcript checks did not arise from candidate-submitted reports.
2. At `ad618766` the verifier required the exact versioned report structure and evidence for every step. All 65 incomplete reports and 12 new altered twins became inconclusive. All complete controls retained the correct verdict. [Public replay](benchmarks/pa-ad618766.json) reproduced every original disposition.
3. At `683e7873` a second export bound target names, universe counts, axiom inventory and declaration counts to a standalone replay. The [reviewer's prefix controls](redteam/review/exports-683e7873.jsonl) show why this matters. A raw kernel success can describe a valid prefix. The reviewer accepted the combined check after replaying the full cohort. The [list of trust assumptions](README.md#review-a-submission) remains part of this result.

## C0 and scope

- [P-B](redteam/pb/README.md) froze 22 declarative mutations with 22 one-argument controls. Both unmodified source arms returned all 88 expected user-space results. H2 still requires bounded model checking.
- [P-C](redteam/pc/README.md) froze 20 negative cases and 15 controls. Seven attempts to lower protected uncertainty and three malformed deliveries were rejected. Ten invalid metadata changes produced no schema error. H7 still requires certificate semantics.
- [H5a](replication/README.md) exhaustively checked 256 inputs, the shared-input counterexample and independent maximum. The threshold of 20 belongs to this finite experiment. The separate H5b study targets 100.
- [Unified C0](../unified_threat_detection_v1/FINAL_REPORT.md) supplies the complementary measurement of what the real observation interfaces can establish.

## Integration history

The [notebook](LAB_NOTEBOOK.md) links measurements to their source revisions. The integrated evidence snapshot is `46dc22f2`. Each side stream retained its own commits. For a rollback review the first-parent diff of the relevant merge and its dependants before reverting. The H1 gate revisions themselves are first-parent commits.

| Merge | Contribution |
| --- | --- |
| `8ea8c8bd` | Independent statement and axiom contract |
| `d6d5fefc` | P-A challenge after the first verifier freeze |
| `0672bb7a` | H5a, P-B and P-C baseline evidence |
| `cdc0cb4f` | Unified public baseline |
| `b96d10b1` | Independent reserve commitments |
| `a0a31ec7` | Report correction review and public H12 schedule |
| `46dc22f2` | Final verifier and proposed ADR scope review |

Use the [reproduction guide](README.md) to inspect the evidence or run a new trial. H2, H3, H4, H5b, H5c, H6 and H7 are outside this decision. No programme graduation, package release, response-policy change or integration into the live audit path is implied.
