# Ordinary document activity in disposable guests

## Protocol before harness development

Registered on 20 December 2026 against `7b547e1`. The
[scoring study](hearth-specificity.md) supplied selected document
notifications directly. This follow-up asks how many observations
and stored warnings reach the production trap component when a
separate process does ordinary work with real files in a disposable
guest. It makes no change to scoring, settings or the installed product.

Only a disposable QEMU or KVM guest and its ordinary unprivileged account
may run the live harness. Use a trusted portable source tree. The reader
prepares a fresh private temporary home **per task**. A short-lived child
loads `DeceptionManager` there with its default sensitivity and the
supported `active_sockets=False` option. A private `events.Log` uses
`desktop=False`. The component still provisions its normal private
fixtures. The workload reads exclusively from its own predeclared document
list. It never inspects managed fixtures, private manifests, keys,
selected watch identities or listening endpoints. No network, real
notifications, live scanner service, attack examples, process sweep,
malware, user files or system changes enter this benchmark.

### Conditions and labels

Every document is benign synthetic text, 2,048 bytes. Spread these
across ordinary folders beneath Documents. Set the generated files'
access and modification timestamps to 60 days ago in discovery and
90 days ago in validation. Each partition uses different plain content.
The production manager chooses its own monitored subset. Keep its
normal randomness. All tasks start with an empty history and score.

| Task | Discovery library / reads | Validation library / reads | Operation |
| --- | ---: | ---: | --- |
| Metadata | 96 / 0 | 144 / 0 | Check metadata without opening contents |
| Lookup | 12 / 1 | 20 / 1 | Read one note |
| Catalog | 96 / 12 | 144 / 20 | Index a fixed subset of notes |
| Index | 96 / 96 | 144 / 144 | Index the whole library |
| Archive | 96 / 96 | 144 / 144 | Build and verify an in-memory ZIP of the whole library |

Use one fresh home per row, five rows in one invocation. Run discovery
and validation from the same frozen harness on each selected guest and
portable build. Keep all rows, including invalid or incomplete ones.
Each row is one session. Reads, repeated observations, persisted rows
and the two builds on one guest are not independent users. The designs
are paired by task. Random selection can vary across runs. Never pool
them into an incidence estimate or select settings from these outcomes.

### Measurements and checks

1. Record the number of eligible documents and successful content
   reads separately. Require the observed initial watch count to match
   the expected pool for these fixtures. Without disclosing any watched
   identities, bound the initial overlap by
   `max(0, reads + watched - library)` and `min(reads, watched)`.
   Report an exact overlap only when these agree. In particular a
   partial catalog has uncertain overlap.
2. Count public session signals, observed ordinary-document review
   callbacks, major alert callbacks and the manager's cumulative
   major counter when available. File opens can produce several
   observations. They are not a distinct-document count. A record
   may arrive without producing a visible review.
3. Count unique stored ordinary and major event rows independently.
   Count the corresponding entries available through the ordinary
   Activity reader. Distinguish review rows from urgent rows. No actual
   display, read receipt, popup frequency or disruption is measured.
4. Require a quiet start, active watches, disabled listeners, no reported
   coverage gap or overflow and a valid fresh ledger. Track attribution
   timeouts. Check the owner and file identity, expected content, payload
   lengths, coverage at the end and consistency of counters. Surface
   unexpected signals, missing telemetry or mismatches explicitly.
   Observe until a bounded quiet period after the work finishes.
   Never infer a reader identity from timing alone.
5. Test the harness locally only with synthetic files, fake summaries,
   mocked components and an inert process fixture. Do not start the
   manager or any monitor on the host. Report only aggregate counters,
   condition identifiers, timings and fixed health codes. Do not print
   filenames, command lines, PIDs, device or inode IDs, event text,
   generated content, raw history, host names, keys or endpoint data.

## Implementation and local validation

Protocol `f8615d5`, [frozen harness](../benchmarks/guest_documents.py)
`d00e5ef`. The parent process creates and timestamps the notes before
the child provisions the file monitor. It then waits for a quiet,
healthy, fresh baseline. The parent checks the identities of the
original notes and opens only the entries in the chosen workload.
It verifies every byte against generated content. The archive remains in
memory and is read back for CRC verification. The child receives no
document list. It uses the normal cold-pool discovery and inotify event
handler, counts emitted review and major requests and forwards each
unchanged to a private local history. Both listeners and desktop sends
are disabled. The supervisor allows 12 seconds per child session.
The child drains until 150 ms of quiet after the parent completes its
work. The five fixture preparations and temporary-directory cleanup
take place outside the child-session timing.

Ten [focused tests](../benchmarks/test_guest_documents.py) passed,
including all ten task and partition combinations, unchanged input
identity, VM and account guards, timeouts, redaction, incomplete
coverage, counter consistency and the legacy status shape. The child
test uses anonymous pipes, a simulated component and an in-memory
SQLite journal. No HearthAV monitor was started on the development host.

## Disposable guest findings

Integration ran the frozen harness against portable revision `7b547e1`
in Arch Linux and openSUSE guests. The [reviewed aggregate records](../benchmarks/hearth-guest-documents.jsonl)
contain ten rows per guest. I checked the four supplied JSON Lines logs
for the expected field set, five task identities in each partition, read
and pool counts, exposure bounds, time bounds, consistency of counters
and stored rows, empty issues and the absence of notification measurements.
The only added fields are a fixed guest label and source revision.
All 20 rows passed these checks. The local mock tests did not produce any
of these observations.

**All 12 catalog, full index and archive sessions requested a major alert.**
None of the four metadata checks or four single lookups did. The
discovery and validation partitions agreed on which tasks produced
major requests in both guests. The totals below are sums across four
fresh sessions per row. The final columns count entries available through
the Activity reader, not delivered notifications.

| Task | Successful document reads | Signals | Review requests | Major requests | Review rows | Urgent rows | Attribution timeouts |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Metadata | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Lookup | 4 | 8 | 8 | 0 | 4 | 0 | 0 |
| Catalog | 64 | 44 | 44 | 4 | 4 | 4 | 0 |
| Index | 480 | 384 | 384 | 4 | 4 | 4 | 27 |
| Archive | 480 | 384 | 384 | 4 | 4 | 4 | 29 |
| **Total** | **1,028** | **820** | **820** | **12** | **16** | **12** | **56** |

For each full index and archive task, 48 initially monitored documents
were in scope and 96 signals arrived. Each single lookup involved one
initially monitored document and produced two signals. This is consistent
with [the watch mask](../../HearthAV/deception.py) including both
`IN_OPEN` and `IN_ACCESS`. The public counters do not expose a per-record
mask, so this observation cannot prove the composition of each pair.
The catalog's exact initial overlap remains unknown. In Arch and openSUSE
respectively, the catalog yielded 10 and 16 signals in discovery and
8 and 10 in validation. No selected document identities were collected.

The manager's reported number of major requests matched the callback
counts. Stored and Activity counts also agreed. The difference between
820 ordinary review requests and 16 review rows is consistent with
history deduplication. Processing requests before deduplication can
still cost work. All 56 attribution timeouts occurred in the eight full
index or archive sessions, ranging from 5 to 9 per session. A timeout
indicates limited attribution. The public counters cannot establish the
reader or count lost file observations from these timeouts.

Median parent work time was 0.90 ms for metadata, 0.29 ms for lookup,
3.19 ms for catalog, 9.68 ms for indexing and 25.61 ms for archive
creation. Median full child session time was 346.83 ms, including
startup, supervision, the fixed quiet period and clean shutdown.
The 20 sessions totaled 7.14 seconds on that measure. These timings
include file checks and workload processing. There is no paired
unmonitored control from which to estimate the incremental CPU or wall
cost of event handling alone.

### Baseline incompatibility

The integration runner also tried portable `259828d`. Its public
summary lacks `coverage_incomplete`, `event_overflows`,
`attribution_timeouts` and `requested_listeners`. All 20 attempts were
rejected as `invalid=coverage` before scoring. Keep these cases
unscored and separate from the successful runs. Missing counters cannot
be interpreted as zero. No performance or alert comparison between
these revisions is supported.

### Interpretation

The experiment reproduces urgent alerts on ordinary operations in real
guest filesystems. It also shows why engine signals, unique history rows
and visible notifications need distinct denominators. An urgent trap
event alone cannot confirm compromise, prove who read the file or
establish that an unrelated signature result is wrong. Preserve the
existing urgent guidance and distinguish the two observations in status
reports. Review the repeated processing cost and attribution quality on
independent representative workloads before changing any policy.

There are only two guest configurations, with deliberately old generated
documents and no live desktop, competing scanner, normal day of prior
events or independently adjudicated incidents. The exact monitored subset
varies by run. Counts cannot estimate production false alarm frequency,
population accuracy, real notification delivery or performance of the
complete antivirus. No settings were changed.

## Reproduction

Run the local tests with the Python standard library. They create only
temporary notes and inert stand-ins.

```sh
python3 -IBS -W error::ResourceWarning research/benchmarks/test_guest_documents.py
```

For the monitored trial, copy the standalone harness into a **disposable
QEMU or KVM guest** with Python and systemd-detect-virt. As an ordinary
guest user, set `PORTABLE_SOURCE` to the trusted directory containing
`scanner.py`, `events.py`, `deception.py` and supporting modules. The
repository root is also accepted. No daemon or desktop session is needed.

```sh
python3 -IBS guest_documents.py --disposable-guest --source "$PORTABLE_SOURCE" --partition discovery
python3 -IBS guest_documents.py --disposable-guest --source "$PORTABLE_SOURCE" --partition validation
```

Each invocation writes five path-free JSON lines. A detected health or
consistency issue gives exit status 2. Preserve the issue separately and
withhold that session from workload comparisons.
