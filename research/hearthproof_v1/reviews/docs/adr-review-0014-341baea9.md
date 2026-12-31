# Independent architecture review of ADR 0014

31 December 2026 UTC · Static review of `56085b3675fb73fa9a70339d38ff4d462c453e2f` through `341baea93e7ba61e78e5afd62b03e93d4d65b911`

**Disposition.** No product blocker identified for a stable checkout. Proposed ADR 0014 covers the Tier 3 tooling changes and complements ADR 0012. The comparison plan at `68564d1f` preceded the product edit.

- All five consumers shared the same directory exclusions. The new immutable listing lives only on one enabled cache instance per root. Uncached discovery, Markdown and contract walks remain independent. Only analysis entries persist. The full drift comparison still runs.
- Explicit owners and entrypoints retain precedence over the nearest parent. The standalone two-argument Python discovery call remains valid. Service links retain unit order and exact absolute matches against whitespace-split tokens. The two generated ledger edits reflect a moved import.
- The cache readers drain short regular-file reads. Scope the no-follow and nonblocking claim to those descriptor readers. Other generator paths use ordinary file reads. The listing assumes no concurrent edits.

## Runner addendum

At `341baea9`, `reviews/docs/measure.py` still targets the prior pair. I separately inspected the working-tree revision with SHA-256 `a4570e6a5d8430ba737ca1d7ccc2002d6d10f5b579e26f51044b9f85a9992abc`. It resolves that mismatch, preserves six alternating blocks and the 500 ms budget, and checks both older receipts and runner hashes against their respective commits. I confirmed both historical Git blobs and runner digests match. Default replay also expects `inventory.json`.

The runner checks each revision against its own graph. A separate comparison on identical source inputs is needed for byte parity. I ran no generator, tests or timings. This review makes no latency or acceptance claim.
