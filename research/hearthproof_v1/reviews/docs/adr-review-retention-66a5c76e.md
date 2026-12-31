# Independent ADR 0014 follow-up on cache retention

31 December 2026 UTC · Static review of `341baea93e7ba61e78e5afd62b03e93d4d65b911` through `66a5c76e5af889e8c03c88b2c92c947e5c12f30b`

**Disposition.** No architectural blocker identified. Proposed ADR 0014 covers the cleanup and confines the descriptor guarantees to the two cache readers.

**Retention.** The earlier review found obsolete cache records while the generated unit list remained accurate. Unit, Rust IPC and Python audit-symbol collectors now record active keys on hits and misses, then prune only their respective prefixes after each pass. IPC constants and user-unit membership use separate prefixes. The new test checks repeated collection, rename, removal and unrelated entries across cache reloads. Cache bytes can intentionally differ after removals. The checked-in ledgers are unchanged.

**Evidence.** The committed runner matches the previously reviewed copy and the digest in `inventory.json`. Both graph hashes match their Git revisions. The timing and opposite-generator checks cover `56085b36` and `341baea9`. They predate the cleanup and its extra key scans. The candidate met the 500 ms limit in four of six blocks. Those observations cannot establish latency at `66a5c76e`. I inspected source and receipts only, with no generation, tests or timing runs.
