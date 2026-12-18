# Local detection and replay

Run these checks from `HearthAV/core` as an ordinary user. They use synthetic input and leave the host's firewall and kernel untouched.

```sh
cargo test --locked --release --offline --all-targets --all-features -p hearth-abi -p hearth-fusion -- --nocapture
cargo clippy --locked --offline --all-targets --all-features -p hearth-abi -p hearth-fusion -- -D warnings
cargo run --locked -p hearthd -- replay v1 < private-frames.bin
```

Use `v1` for the 88-byte dev3 binary stream and `v2` for 128-byte normalized events. Replay one boot per run. The detector validates records before updating state. The [release replay test](tests/replay.rs) uses the unmodified [Python generator](../../../../benchmarks/core_replay.py) and matches each rule, PID, process start and timestamp. The release check matched all 18,432 cards across 128,000 records, including legitimate actions that resemble suspicious ones. Another 250 sequences from the dev3 unit suite matched the reference sensor rules. These fixtures establish compatibility. Field detection rates remain unknown.

The [pressure test](tests/pressure.rs) processed 295,938 synthetic events for 64 accounts in 0.578 seconds with 38,396 KiB peak resident memory on the development host. These figures cover one release detector test process. They exclude the daemon, workers, kernel maps, packet processing and database I/O.

## What a warning means

- Seven stateful rules relate event attempts by user, process identity and ancestry. Credential access followed by a network attempt merits review even if the connection failed. A local resolver request has its own rule.
- File hints use device and inode plus generation where available. The graph holds at most 16,384 processes and 16,384 artifacts. Dropped events and eviction can leave gaps.
- A per-account statistical scorer estimates target, transition, time and network surprise. Cards report the three largest contributions in natural log units. Unusual observations contribute decaying evidence with a six-hour half-life, or 24 hours for persistence artifacts. A spawned process or executed artifact can inherit 70 percent of a predecessor's suspicion.
- Statistical evidence alone cannot raise a Major Alarm. The initial threshold of 8 requires evidence from multiple tactics. Self-defense and agent metadata denials bypass that threshold. Weights are engineering estimates awaiting field calibration. The pipeline itself has no containment authority.
- Automatic learning samples up to one observation per minute when the process birth was observed. Candidates wait at least 24 hours and expire after 72 hours. Lost telemetry discards pending candidates. A flagged family, unusual score, agent zone, quarantine, download origin or ephemeral execution excludes its observations. Learning and calibration restart cold unless an administrator enables signed checkpoints. Pending observations and the process graph always restart empty.
- The weighted rank test produced 782 scores below 0.01 among 100,000 exchangeable synthetic draws. Real event streams have dependencies and shifts. The fixture does not establish a one-percent error bound in production.

## Optional package context

Run `cargo run --locked -p hearth-fusion --example inventory -- dpkg` on the target system from a trusted, unprivileged administrator account. Select `rpm` or `pacman` for those databases. The helper writes a local machine-specific inventory to stdout. An administrator can review it and atomically install it as root-owned `/etc/hearthd/package.index` before startup, with no group or world write permissions. Regenerate after package changes. Keep the inventory private.

Only package-owned, root-controlled executable files directly under `/usr/bin` or `/usr/sbin` qualify. The service rechecks device, inode, ctime and length at execution and before applying a score reduction. Standard unsigned builds receive no penalty. Confirmed ownership lowers the score by 1.5, or 2 during the first hour after a changed identity at the same path appears in a refreshed index. Execution triggers a metadata check at most once a second. On a changed index the daemon suspends trust while one background worker verifies the replacement. A file descriptor pins the index during reading. Immediately before any reduction, the service checks both the installed index and the image identity again. The collector stops at 16,384 entries or 4 MiB. This is ownership evidence only. It cannot authorize a file or verify publisher identity. Only the dpkg collector was exercised here.

## Evaluation before a model change

The optional `features` example reads a previously consented single-account stream from stdin. Use `cargo run --locked -p hearth-fusion --example features -- --consent v2` to emit coarse categories and transition lags locally. Activity patterns can still identify a user. Protect the output and discard partial output on errors. The utility never starts collection or uploads data.

The `quality` example consumes one local comparison via stdin. Supply exactly 30 consecutive `day INDEX FALSE_MAJORS FALSE_INTERVENTIONS` rows starting at day 1 and independent held-out `case TRUTH V1 V2` rows. Each case uses three hexadecimal bitsets of up to 128 local node IDs. Exact sets must match. The example requires zero false candidate Major Alarms and a paired one-sided Hoeffding bound below 0.01 before recommending independent review. It reports interventions separately. It cannot authenticate a trial or promote a model.

Outstanding work includes live network enrichment, wider rule language support, automatic package hooks and validation of slow drift alerts under changing real workloads. The [offline JEPA pilot](experimental/README.md) has only been tested on synthetic data. Real opt-in training, a full 30-day comparison and a live workload resource audit are still needed. The shipped default remains the statistical scorer.

## Optional detection rules

[The example JSON](examples/rules.json) is a complete starter file. An administrator may install a reviewed file as root-owned `/etc/hearthd/detection.json` before service startup. Keep the file and parent directory unwritable by other accounts. An invalid file is rejected as a whole. The built-in checks remain available.

The compiler accepts one JSON object containing `sigma`, `eql` or both. Limits are 64 KiB and 16 rules in total. IDs must be unique, 1 to 48 characters long and limited to lowercase ASCII letters, digits, underscores and hyphens. Use a descriptive ID free of private details. The private ledger records the ID. The desktop receives the fixed category `fusion.sigma` or `fusion.eql`.

- The Sigma subset accepts a JSON `detection` object with a single `selection` mapping and `condition` equal to `selection`. All fields in a selection must match.
- The EQL subset accepts `sequence by process.entity_id with maxspan=30s` followed by two to four `[any where ...]` clauses. Replace 30 with an integer from 1 to 300. Use exact ` == ` comparisons with JSON scalars, joined by ` and `. The account, agent zone, PID and process start must all match. Exiting a process, losing observations or evicting graph state clears partial matches.
- Both support `event.action` (required), `target.class`, `process.name`, `destination.port` and `agent.zone`. The [compiler](src/declarative.rs) lists the action and class vocabulary. The short task name is an untrusted case-sensitive hint. Ports are integers from 1 to 65535 on network events. The zone flag is boolean. These are event attempts, including denials. Wildcards, scripts, regex, arbitrary YAML and commands are unsupported.
- Each account and rule has a 60-second window starting with its first match. The first match sends one desktop notice. The private ledger records the first eight distinct lineages in the window, once each. All matches exclude their lineage from automatic learning, including repeats and those beyond the limit. These checks are advisory. They carry no independent power to freeze, kill, grant access or change a Major Alarm threshold.

## Optional signed learning state

The daemon expects a private 32-byte random Ed25519 seed delivered as a systemd credential named `learning.key`. Provision a fresh key for each installation. Keep a separate root-owned `/etc/hearthd/learning.pub` containing the lowercase hexadecimal public key, a space and the earliest acceptable save timestamp in Unix seconds. The [provisioning helper](examples/learning_key.rs) creates the seed and the corresponding pin together. It refuses an existing destination, a final directory symlink or a directory accessible by other accounts. Keep the trust file outside the service's writable state directory. Without the pin, no learning state is loaded or written.

For a fresh installation in a disposable guest, build the helper as a regular user from reviewed sources. Provision before enabling the object guard. The following assumes the packaged service is present, the clock is correct and the new key directory, pin and drop-in do not exist. Only grant administrative access to a trusted build.

```sh
cargo build --locked --offline --release -p hearth-fusion --example learning_key
sudo install -o root -g root -m 0755 "${CARGO_TARGET_DIR:-target}/release/examples/learning_key" /usr/local/sbin/hearth-learning-key
sudo install -d -o root -g root -m 0700 /etc/hearthd-secrets
sudo /usr/local/sbin/hearth-learning-key --create /etc/hearthd-secrets
sudo install -o root -g root -m 0644 /etc/hearthd-secrets/learning.pub /etc/hearthd/learning.pub
sudo install -d -o root -g root -m 0755 /etc/systemd/system/hearthd.service.d
printf '%s\n' '[Service]' 'LoadCredential=learning.key:/etc/hearthd-secrets/learning.key' |
  sudo install -o root -g root -m 0644 /dev/stdin /etc/systemd/system/hearthd.service.d/learning.conf
sudo systemctl daemon-reload
sudo systemctl restart hearthd.service
```

For an existing seed, `hearth-learning-key --public` accepts exactly 32 bytes from redirected standard input and prints only the public key. Never place secret bytes on the command line, in environment variables, or in the trust file. Keep one protected offline backup of the key if continuity is required. Removing the public pin and credential drop-in, reloading systemd and restarting the service returns to volatile operation. This does not erase old checkpoints.

The daemon staggers saves by account about once an hour. A single background worker checks and writes the detached snapshot. A write pending over 30 seconds produces a coverage notice. Without 24 hours of eligible observations there may be no file at all. A private per-UID file, `learning-UID.signed`, stores only mature aggregate categorical counts, calibration windows, counters and frozen model references. An Ed25519 signature covers the format, UID, time and payload. A new file replaces the old one via a private temporary file, synchronization and atomic rename. Each file is limited to 512 KiB. Signatures authenticate data. They provide no encryption.

Unchanged data keeps its original timestamp. At startup and on scheduled writes the daemon checks the signature, UID, administrative floor, timestamp, model counts, calibration windows and frozen drift references. While running, it remembers the previous signature and rejects unexpected replacement, creation or deletion.

- **Scorer upgrade.** The eight-table scorer writes `HMM2`. On upgrade, the daemon verifies the old signed `HMM1` model, calibration and frozen references, then uses the same archive slots and notice as expired history. It learns fresh timing and score distributions from eligible events. Invalid history stays in place for review.
- **Expired history.** A verified checkpoint remains eligible at exactly seven days. After that, the daemon atomically moves the original bytes to the first vacant private archive slot, `learning-UID.expired-0.signed` through `learning-UID.expired-3.signed`. It never overwrites a slot. The affected user sees `coverage.learning_expired`. A new baseline needs fresh clean observations and the full learning delay. Expiry during an idle session also discards the old learner and its pending samples. A strict library restore or direct save still refuses an expired file. Only the daemon recovery path archives it.
- **Verification failed.** A future save, a save below the administrative floor, an invalid signature, inconsistent state or an unexpected replacement produces `coverage.learning_integrity`. The disputed checkpoint stays in place. That account's scheduled writes are paused. Live detection continues.
- **Storage or configuration problem.** A full archive, unavailable atomic move, unreadable state or unavailable credentials produce `coverage.learning`. Check the private directory, clock, pin, credential and available storage. Preserve any disputed files offline before changing state. For full slots, move reviewed archives to protected offline storage. Restart the service after correcting the cause. It will recheck any active checkpoint.

Reset or rotate trust when reassigning a UID or changing which activity qualifies for learning. Across a restart, a valid older file inside the permitted window can still be replayed. A trusted clock and administrative floor are required. Compromise of the signing credential or live service defeats this trust boundary.

Separate frozen models rotate after 7, 30 and 90 days on the next clean save. At most once per day, compare up to 64 newly committed clean samples with each frozen model. Samples collected during a verified package change grace period are omitted. At least 32 eligible samples are required. Three successive increases of at least 0.1 nat with a gap of at least 0.5 nat above the current scorer trigger `fusion.slow_drift`. This experimental threshold can also reflect ordinary workload changes. It requests review without automatically resetting the model or restricting applications.

## Optional journal metadata

The [socket](../../system/hearth-journal.socket) and [reader](../../system/hearth-journal@.service) are separate units. Opt-in requires an administrator to configure `metadata` in `/etc/hearthd/journal` and start the socket before the daemon. Only the isolated reader needs membership in `systemd-journal`. It reads new structured records with fixed fields, a null standard input and no daemon credential. The daemon checks the root-owned socket, group, mode, device, inode and peer credentials of PID 1. Its side of the connection is read-only.

For the same disposable guest, with both units installed and the distribution's journal group permissions in place, opt in only after reviewing the [fixed field list](../../system/hearth-journal@.service).

```sh
printf 'metadata\n' | sudo install -o root -g root -m 0644 /dev/stdin /etc/hearthd/journal
sudo systemctl daemon-reload
sudo systemctl enable --now hearth-journal.socket
sudo systemctl restart hearthd.service
```

Keep `hearthd` out of the journal group. To disable the reader, remove the opt-in file, disable and stop the socket and restart the service. No general-purpose query channel is exposed. A missing or disconnected reader produces a coverage notice. The daemon processes at most 16 KiB per 250 ms poll and reports each type of journal notice at most once per account per minute.

Personal authentication alerts and SSH, sudo and pkexec session starts require an enrolled audit login UID. A root audit record for failed USER_AUTH with the explicit unset UID 4294967295 and actor sshd or sshd-session gets a separate host-wide `journal.ssh_unattributed` advisory at most once per minute. The private ledger stores no UID for it. Missing or ambiguous IDs never imply a user or a host SSH failure. User timer starts require the matching user manager. Critical kernel priority is reported across enrolled accounts. These advisories do not enter learning or containment.

The parser accepts JSON escapes and ignores unrelated fields with repeated values, byte arrays or nulls. Every field used for a decision must contain a single usable string. A malformed, truncated or oversized row, or a row with unusable required metadata, increments a loss counter once. The maximum row length is 4096 bytes before the newline. The private ledger records only aggregate dropped counts under `coverage.journal_loss`. The desktop gets at most one loss notice per minute. On disconnect the final partial interval is recorded. Counts cover only received records. Missing audit configuration or messages dropped before reaching the parser can leave further gaps. No free-text journal messages, user-supplied queries or historical backlog are requested. The reader's journal group permits broad local access, so enable this only after reviewing the service boundary.

## Synthetic validation

Run this [restart test](tests/opt_in.rs) independently without any privileged components.

```sh
cargo test --offline --locked -p hearth-fusion --features synthetic-validation --test opt_in
```

The 14-day synthetic delayed-learning test increases the number of provisional samples flagged after observation each day. After accounting for the last day still awaiting commitment, the resulting model matched a reference trained only on the clean categories. A separate 90-day synthetic clock test checks frozen rotations and repeated drift. Neither test establishes how often real attacks are correctly flagged or recognized as drift.

The [stationary build calibration test](tests/calibration.rs) trains on 8,192 generated events, primes the calibration window with 256 separate examples and evaluates 100,000 additional draws. There were 455 scores below 0.01. This is one synthetic distribution with discrete ties. It does not measure the false alarm rate of a real workstation.

For a repeatable CPU load, run the following from the core workspace. The generated projects contain no dependencies or build scripts. The fixture compiles two temporary libraries concurrently and sends independently generated cold-start events through the Rust detector with the example rules loaded.

```sh
cargo build --locked --offline --release -p hearth-fusion --example build_replay
python3 -IBS crates/hearth-fusion/examples/build_load.py "${CARGO_TARGET_DIR:-target}/release/examples/build_replay"
```

Each run sent 60,000 synthetic events in 300 bursts over six seconds. All nine historical runs completed without late 20 ms bursts, advisories or Major Alarms. Each row summarizes three local runs.

| Run conditions | Replay CPU, one core | Peak child RSS, KiB | 99th percentile call time |
| --- | ---: | ---: | ---: |
| Initial generated builds | 0.79 to 0.92% | 12,200 to 12,324 | 2.54 to 3.38 µs |
| Dev5, concurrent release build | 1.67 to 1.71% | 12,268 to 12,644 | 3.87 to 3.99 µs |
| Dev5.1, concurrent release build and guest tests | 1.69 to 1.73% | 12,312 to 12,476 | 3.91 to 4.00 µs |

Two dev5.1 runs exceeded the proposed 1.7% whole-system CPU target on the replay process alone. The CPU budget remains unproven. Child measurements use `wait4` and can include launcher overhead. The fixture observes no actual compiler events. The full daemon, event loss at the kernel boundary, enforcement, checkpoint I/O and long-term steady memory still require separate workload tests.

### Detector CPU comparison

A separate timing build broke the original processing loop into stages using monotonic timestamps. Three unpaced passes of 2.4 million synthetic build events each put 39% of measured stage time in graph entry, completion and exit, 13% in artifact lookup and provenance, 10% in prediction and calibration and 9% in final fusion and card construction. Timestamp overhead is included in those estimates. The comparison below uses release binaries without those timers.

- The most recent process and artifact each occupy one slot within their original LRU limit. Repeated access avoids hash and ordered-tree updates. Initial process setup reuses the allocated lineage. Lowercase task labels can be borrowed for the duration of the call.
- Each built-in model keeps at most 32 exact categorical predictions. A different input in the same slot triggers a full recomputation. Every training batch clears these predictions. The calibrator keeps up to 16 exact ranks keyed by regime and score bits. Every window change or restore clears them. Neither table is serialized. No paths, process names or identities enter them.
- Silent events still update the graph, rule state, prediction, delayed learning and exclusions. Only final score combination and card construction are skipped when no alert can be emitted.

The unchanged [build fixture](examples/build_replay.rs) and [load generator](examples/build_load.py) ran on Linux x86-64 with Rust 1.95.0 and GCC 11.4.0. Each binary ran four times. All 480,000 events completed with zero late bursts, advisories or Major Alarms.

| Release binary | Replay CPU, one core | Median CPU time per run | Median of per-run p99 call times | Peak child RSS, KiB |
| --- | ---: | ---: | ---: | ---: |
| Before changes | 1.53–1.65% | 95.55 ms | 3.76 µs | 12,132–12,348 |
| After changes | 0.99–1.12% | 64.15 ms | 2.91 µs | 12,176–12,364 |

Median detector CPU time fell 32.9%. The fixture exercises a cold learner and repeated process activity. A busy system with mixed identities, mature calibration, real alerts or frequent policy work can have different costs. This result leaves headroom against the proposed 1.7% budget for this detector fixture. Whole-system performance remains unverified.

To repeat the ordering, set `BEFORE_CORE` and `AFTER_CORE` to the absolute core workspace paths from before and after the changes. Use the same toolchain and cached dependencies for both builds.

```sh
out=$(mktemp -d)
cargo build --manifest-path "$BEFORE_CORE/Cargo.toml" --target-dir "$out/before" --locked --offline --release -p hearth-fusion --example build_replay
cargo build --manifest-path "$AFTER_CORE/Cargo.toml" --target-dir "$out/after" --locked --offline --release -p hearth-fusion --example build_replay
for variant in before after after before after before before after
do
    echo "$variant"
    python3 -IBS "$AFTER_CORE/crates/hearth-fusion/examples/build_load.py" "$out/$variant/release/examples/build_replay"
done
```

A second, exploratory stress run filled the calibration window before the same 60,000 timed frames. In a temporary copy of the example, feed 1,920 eight-event jobs before starting the burst clock. For job index `j` and offset `k`, use `event(8*j + k)` with the timestamp replaced by `(1 + 61*j)*SECOND + 100000*k`. For timed index `i`, use `event(15360 + i)` with timestamp `1920*61*SECOND + 100000*i`. These indices start at zero. The parent process charges CPU for all 75,360 events. The prelude makes the minute sampler repeatedly select the first event of each job, so the learner sees a skewed history. Each timed run produced 7,500 advisories, zero Major Alarms and zero late bursts. Two baseline runs measured 2.54% each. Two optimized runs measured 1.49% and 1.52%. These synthetic advisories illustrate sensitivity to the sampling schedule. Their frequency cannot predict ordinary desktop alert volume.

The [scorer tests](src/scorer.rs) compare predictions, feature attribution and weighted ranks to direct calculations bit for bit through collisions, new commitments, window eviction and restoration. The [graph test](src/graph.rs) compares order, capacity and evictions to a simple queue. The [replay tests](tests/replay.rs) exercise interleaved parents and children, silent evidence, user isolation, cooldowns and the original detector fixtures.

## Recovery and grouping regression checks

Run these from the core workspace with the cached dependencies.

```sh
cargo test --locked --offline -p hearth-fusion --all-features --all-targets
cargo test --locked --offline -p hearthd --all-features service::analysis::tests
cargo clippy --locked --offline -p hearth-fusion -p hearthd --all-features --all-targets -- -D warnings
```

The synthetic cases cover the seven-day boundary, ten-day idle recovery, corrupted signatures, key and floor changes, validly signed malformed anchors, private archive collisions, capacity limits, UID isolation and new clean commitments after recovery. Journal cases include escaped and repeated fields, binary arrays, nulls, missing and duplicate IDs, explicit unset SSH login UIDs, partial reads and aggregate losses. A churn test feeds 20,000 distinct process identities and checks eight ledger records and one desktop notice in a single custom rule window. The [expired checkpoint generator](tests/probes/expired_fixture.rs) uses a publicly known test seed and emits a synthetic pin and checkpoint for disposable guests only. Never use this seed or pin on an installed system.

## Isolated journal verification

The [guest harness](tests/journal_guest.py) uses the existing VM fixture, a temporary disk and a synthetic consumer. It passes no host filesystem mounts or network card to QEMU. Run unprivileged from the core workspace with a compatible x86-64 fixture kernel and the VM dependencies.

```sh
cargo build --locked --offline --release -p hearth-fusion --features synthetic-validation --example journal_guest
python3 -I crates/hearth-fusion/tests/journal_guest.py \
  --probe "${CARGO_TARGET_DIR:-target}/release/examples/journal_guest" \
  --kernel "$FIXTURE_KERNEL"
```

Linux 7.0.9 with systemd 249 passed the guard for absent opt-in, the PID 1 peer check, the generated credential owner and mode check, delivery of synthetic critical kernel metadata and teardown with the consumer. The actual reader used a separate dynamic UID with journal-group access, empty capability sets, no daemon group, no inherited credential directory or private environment marker, no-new-privileges and active seccomp. The minimal guest has no tmpfiles service. The first attempt lacked journal group access and the reader exited. The harness now provisions that permission only inside the guest. SSH, Polkit, user timers and auth failures have parser fixtures only. This trial did not enable a host journal reader.
