# HearthProof v1 · C0 and H1 registration

Registered 30 December 2026 UTC on `codex/hearthproof-unified-c0-h1`. The [proposal](../proposals/hearthproof_v1/STUDY_PROTOCOL.md) and its original register remain unchanged. The study uses `68b4324a9787d6a86e5c2236fe0a1b555c6af09a`, the first shared baseline here with the scanner refinement merged. ADR-0005 now covers that refinement. The H1 budget is **zero growth from 147,461 privileged lines**, which is stricter than the proposal's 147,463 ceiling.

## C0

* Freeze the H1 challenge and scoring rules before accepting solutions. Independent reviewers control specifications, allowed axioms and cases. Corpus ownership, solution ownership and judgment have separate histories.
* P-A requires at least 20 distinct negative cases, ten valid controls and an independent replay. A checker outage, resource exhaustion or malformed report is an infrastructure failure. Never count it as a successful rejection. Record valid and invalid results separately and report both denominators. For zero misses the lower endpoint of the two-sided 95% exact binomial interval is $0.025^{1/n}$. With 20/20 this rounds to 83.2% at one decimal. This descriptive calculation assumes independent trials and cannot establish safety beyond the suite.
* Freeze at least twelve P-B policy mutations and fifteen P-C certificate cases, with positive controls. P-B and P-C are future verification targets for H2 and H7. A frozen fixture alone earns no pass on either.
* Independently replicate H5a on all 256 inputs. Threshold 20, maximum absolute error `1e-12`, exact floored mean `237571/12800` and 93 crossings, raw mean one and one crossing. Require 1/2 shared-input crossings and 3/2 independent maximum mean. Keep this separate from H5b's proposed threshold of 100. Record baseline source digests and the scanner change's effect on the helper. No field inference.

## H1

Require an immutable challenge, allowed axioms `propext`, `Classical.choice` and `Quot.sound` only, type and universe checks, a real comparator run and an independent lean4lean replay. Use a separate clean build for each candidate. Include true dependent or polymorphic obligations. A source lint or self-reported assertion alone cannot accept a proof. Require all P-A cases and valid controls, zero unauthorized specification changes, no proof dependencies in any shipped edition and no weakening of audit evidence rules.

Measure end-to-end warm `hearthaudit.py run --tier S0 --json` wall time using a monotonic clock, three warm-ups and 100 subprocesses per condition. Nearest-rank p99 must be at most 1,000 ms on the host. Report both before and after. Require successful generated-document, contract, architecture and S0 checks. Keep the global verdict and external evidence locks intact. Use isolated guest replays for applicable baseline experiments. Report which code and tools ran in each environment. No production integration, release or merge to main is part of this experiment.
