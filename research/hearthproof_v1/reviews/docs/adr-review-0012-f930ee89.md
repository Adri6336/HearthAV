# Independent ADR 0012 follow-up on cold traversal

31 December 2026 UTC · Static review of `90e999cbe8f5a054ed3be4778b7c69343db4cc60` through `f930ee890e415bba4515bedb4c6c2a143cd19fdd`

**Disposition.** No new blocker identified in the reviewed source changes. ADR 0012 remains proposed.

- **Python graph.** The queue preserves breadth-first order among imports, assignments and calls. Skipped nodes cannot contain these sites in parsed Python. Import ancestry is intact. Two passes over the collected sites retain alias discovery and propagation order, and stable line sorting retains same-line order. Simple importer forms match the previous checks. Complex loader names still use `ast.unparse`. The complexity counters skip nodes that contribute no decisions.
- **Contract diagnostics.** An `OSError` from the checker now returns a failure before a success can be stored. The missing literal source test covers the reported case. The new input test compares live Python text reads against hashed files. Compiler and non-text dependencies remain outside that test.
- **Rescue.** The shared word boundaries apply to the same prose alternatives. Both zero-count phrases retain their optional suffix. Bracketed and JSON forms remain separate, with replacement and normalization unchanged. This is a runtime change in `offline_boot_rescue`, outside the documentation tooling decision.

I inspected frozen source and test diffs. I did not execute tests, regenerate ledgers or measure latency. The unchanged cache version makes an uncached comparison important for confirming graph and metric parity. Earlier timing evidence concerns earlier revisions.
