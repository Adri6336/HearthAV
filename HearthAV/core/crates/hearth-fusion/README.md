# Local detection and replay

Run these checks from `HearthAV/core` as an ordinary user. They use synthetic input and leave the host's firewall and kernel untouched.

```sh
cargo test --locked --release --all-targets -p hearth-abi -p hearth-fusion -- --nocapture
cargo clippy --locked --all-targets -p hearth-abi -p hearth-fusion -- -D warnings
cargo run --locked -p hearthd -- replay v1 < private-frames.bin
```

Use `v1` for the 88-byte dev3 binary stream and `v2` for 128-byte normalized events. Replay one boot per run. The detector validates records before updating state. The [release replay test](tests/replay.rs) uses the unmodified [Python generator](../../../../benchmarks/core_replay.py) and matches each rule, PID, process start and timestamp. The release check matched all 18,432 cards across 128,000 records, including legitimate actions that resemble suspicious ones. Another 250 sequences from the dev3 unit suite matched the reference sensor rules. These fixtures establish compatibility. Field detection rates remain unknown.

The [pressure test](tests/pressure.rs) processed 295,938 synthetic events for 64 accounts in about 0.20 seconds with 36,484 KiB peak resident memory on the development host. These figures cover one release detector test process. They exclude the daemon, workers, kernel maps, packet processing and database I/O.

## What a warning means

- Seven stateful rules relate event attempts by user, process identity and ancestry. Credential access followed by a network attempt merits review even if the connection failed. A local resolver request has its own rule.
- File hints use device and inode plus generation where available. The graph holds at most 16,384 processes and 16,384 artifacts. Dropped events and eviction can leave gaps.
- A per-account statistical scorer estimates target, transition, time and network surprise. Cards report the three largest contributions in natural log units. Unusual observations contribute decaying evidence with a six-hour half-life, or 24 hours for persistence artifacts. A spawned process or executed artifact can inherit 70 percent of a predecessor's suspicion.
- Statistical evidence alone cannot raise a Major Alarm. The initial threshold of 8 requires evidence from multiple tactics. Self-defense and agent metadata denials bypass that threshold. Weights are engineering estimates awaiting field calibration. The pipeline itself has no containment authority.
- Automatic learning samples up to one observation per minute when the process birth was observed. Candidates wait at least 24 hours and expire after 72 hours. Lost telemetry discards pending candidates. A flagged family, unusual score, agent zone or ephemeral execution excludes its observations. Learning and calibration state are in memory and restart cold.
- The weighted rank test produced 782 scores below 0.01 among 100,000 exchangeable synthetic draws. Real event streams have dependencies and shifts. The fixture does not establish a one-percent error bound in production.

## Optional package context

Run `cargo run --locked -p hearth-fusion --example inventory -- dpkg` on the target system from a trusted, unprivileged administrator account. Select `rpm` or `pacman` for those databases. The helper writes a local machine-specific inventory to stdout. An administrator can review it and atomically install it as root-owned `/etc/hearthd/package.index` before startup, with no group or world write permissions. Regenerate after package changes. Keep the inventory private.

Only package-owned, root-controlled executable files directly under `/usr/bin` or `/usr/sbin` qualify. The service rechecks device, inode, ctime and length at execution and before applying a score reduction. Standard unsigned builds receive no penalty. Confirmed ownership lowers the score by 1.5, or 2 during the first hour after a changed identity at the same path appears in a refreshed index. Refresh uses metadata polling on execution. This is ownership evidence only. It cannot authorize a file or verify publisher identity. Only the dpkg collector was exercised here.

## Evaluation before a model change

The optional `features` example reads a previously consented single-account stream from stdin. Use `cargo run --locked -p hearth-fusion --example features -- --consent v2` to emit coarse categories and transition lags locally. Activity patterns can still identify a user. Protect the output and discard partial output on errors. The utility never starts collection or uploads data.

The `quality` example consumes one local comparison via stdin. Supply exactly 30 consecutive `day INDEX FALSE_MAJORS FALSE_INTERVENTIONS` rows starting at day 1 and independent held-out `case TRUTH V1 V2` rows. Each case uses three hexadecimal bitsets of up to 128 local node IDs. Exact sets must match. The example requires zero false candidate Major Alarms and a paired one-sided Hoeffding bound below 0.01 before recommending independent review. It reports interventions separately. It cannot authenticate a trial or promote a model.

Outstanding work includes journal and live enrichment ingestion, external Sigma/EQL compilation beyond the built-in rules, automatic package hooks, signed long-term model checkpoints and drift alerting. The [offline JEPA pilot](experimental/README.md) has only been tested on synthetic data. Real opt-in training, a full 30-day comparison and a live workload resource audit are still needed. The shipped default remains the statistical scorer.
