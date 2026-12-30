# C1 · Registered adapter contracts

30 December 2026 UTC, before candidate implementation or scored replay. Base
`46fcaa8e293a316e6cc27fdb9e04b4a8e4c2beb2`. This adds measurement rules to
[the study protocol](../../proposals/unified_threat_detection_v1/STUDY_PROTOCOL.md)
§§3–5, 8. The C0 transfer matrix and its original pin stand separately.
The scope here is H8 and H9 on synthetic records. There is no production
integration, execution of fixture programs, policy recommendation or acceptance
decision in the adapters.

## Separation and encoding

The reviewer independently produces public inputs, expected outputs and
negative controls in a separate worktree. The candidate reads only JSON lines
of the form `{"api": name, "args": [...]}`, in reviewer order, with the four
names below. Return one raw result per line, same order, without score, case ID
or task echo. Canonical bytes use Python JSON with sorted keys, ASCII escapes,
no spaces, no NaN or infinity and one LF per line. Bind both streams by SHA-256.
Lock candidate code before the first public replay. Publish a commitment to
candidate replies before grading. Only the reviewer scores and can access
reserved inputs or labels. Keep finite suites, separate regression probes,
efficiency twins and any unseen family results distinct. Only the public finite
inputs enter this campaign. No score earns an unseen generalization claim.

## H8 · Temporal representation

`h8.adapt(stream)` accepts exactly `utc_offset_ns` (signed integer added to
monotonic readings to get UTC) and `events` (a list). Required fields per event
are shown here. All arrays use JSON lists. Timestamps are integer nanoseconds,
never floats or booleans. IDs are nonempty printable strings of at most 64
characters. Zero and absent identity are unresolved.

| Field | Meaning |
| --- | --- |
| `id`, `op`, `plane` | Immutable observation ID, operation ID and plane |
| `subject`, `object` | `[epoch, pid, start_ns]` and `[object_id, version]` with string epoch and positive integer PID, start and version |
| `event_ns`, `arrival_ns` | Monotonic readings with 0 ≤ event ≤ arrival |
| `phase`, `fact`, `value` | Typed claim from the table below and a Boolean |
| `origin`, `parents` | Either an origin ID with empty list, or null with nonempty list of parent observation IDs |
| `cue`, `coverage` | Optional cue ID (null if none), certified half-open monotonic `[start, end)` containing the event |
| `deps` | Incoming direct `[parent_op, kind]` dependencies where kind is `sequence`, `spawn` or `handoff` |

| Plane | Phase | Fact |
| --- | --- | --- |
| static | possible | may_write |
| kernel | attempted | open_for_write |
| memory | observed | executable_mapping |
| network | observed | connection |
| deception | completed | canary_change |
| intent | intended | write_request |
| immune | observed | persistence_match |
| integrity | completed | object_change |

The finite domain allows 1–128 distinct reports, ≤1,024 deliveries, ≤512
distinct direct dependencies and all references resolved in the stream. A relay
must preserve its parents' operation, subject, object, phase, fact and value.
Observation parents are an attribution DAG. Operation dependencies form a
separate strict DAG. Neither timing, delivery order, shared identities nor
attribution adds a dependency. Identical redelivery is idempotent.

* Success returns `{"status":"ok","nodes":[...],"edges":[...],"reach":[...],"late":[...]}`.
  Each node carries the event fields except `deps`, sorted parent IDs, sorted
  distinct transitive origin IDs in `roots`, and `bin` and `ready_bin` below.
  Nodes are sorted by ID. Edges are the distinct triples `[parent_op,kind,op]`.
  Reach is precisely the strict transitive closure projected to ordered pairs
  `[ancestor_op,descendant_op]`. Late contains observation IDs. Each set is
  sorted lexicographically. The adapter uses the identity bijection.
* Missing generation or coverage yields `{"status":"unknown"}` for this
  whole-stream query. Unresolved references, unsupported records or limits
  also give unknown. A cycle, immutable ID conflict or incompatible relay
  yields `{"status":"invalid"}`. Score the paired defects individually. No
  partial graph or inference of a negative from a missing observation.
* Set M = 60,000,000,000 and L = 50,000,000. Compute `bin = (event_ns +
  utc_offset_ns) // M`, `ready_bin = max(bin, (arrival_ns + utc_offset_ns -
  L - 1) // M)` using floor division. Late means ready_bin > bin. Thus arrival
  at close plus L counts. Check ±1 ns and equality, events at the minute
  boundary and the next transition in separate probes. A later arrival triggers
  reevaluation. A closed result remains immutable.

Require exact graph, order, time, origin and coverage on 8 planes × 4 activity
contexts × 4 identity contexts × 4 arrival patterns × 2 support patterns
(1,024 rows), plus 1,024 paired outcomes. Each plane has 32 missing generation,
32 missing coverage, 32 cycle and 32 conflict pairs. An empty graph is a
negative control. No complete synthetic field is attributed to a C0 path.

## H9 · Capability and observations

* `h9.summarize(program)` accepts leaves `"skip"`, `"read"`, `"write"` and
  ordered trees `["seq",left,right]` or `["branch",left,right]` of depth ≤2.
  Return a sorted list of distinct possible effects. Skip contributes nothing,
  other leaves contribute their singleton, both constructors take union.
* `h9.realize(program,choices)` returns the ordered list of executed effects.
  Concatenate sequence children. At each visited branch consume the next
  integer 0 (left) or 1 (right), in execution order. Require exactly as many
  choices as consumed. Check the entire tree, including unchosen children.
* `h9.observe(records)` receives only a list of visible
  `{"phase":"completed","effect":"read"|"write"}` records. Return effects
  in order including repetitions. Never infer a completed effect from syntax,
  choice bits or a masked record. The witness check belongs to independent
  comparison with the executed list and the visibility projection.
* Unsupported or malformed input returns JSON null (unknown), including
  `["unsupported",program]`. The empty list denotes a supported empty result.

Require exact summaries on 885 programs against unions of independently
enumerated ordered derivations. Require exact results on 2,163 derivations,
4,326 full and all-writes-hidden observations, and 885 unknown wrappers.
Check observed ⊆ executed ⊆ possible, both paths of branch(skip, write),
and reject a constant all-effects summary.

For a separate baseline comparison lower all supported programs to inert
Python syntax. Use pass, Path on a constant dummy name with read_bytes or
write_bytes, statement concatenation and a distinct unconstrained condition
per branch. Never execute, import or evaluate fixture code. Inspect the pinned
HearthShell `_LayerAnalyzer.run` read/write lists. Also report the pinned ACG
read/write syntax predicates separately from the public ACG result. The latter
classifies specialized behaviors and has no general effect-set contract.
Compare only the image of this lowering, at the level of possible effects.
No conclusion extends to arbitrary scripts, binaries or runtime behavior.

## Replays and timing

Run two fresh host Direct processes and two fresh offline lab KVM boots (two
vCPUs, 2,048 MiB, 420 s per boot), each with separate Direct and Phase-2
processes using the same inputs. Require native confinement flags before
scoring Phase-2. Limit each worker to 512 MiB address space and 180 s. Record
environment, code and I/O digests. Require deterministic parity across all
six outputs before grading. Keep raw elapsed times separate from deterministic
results and from proof and static analyzer timings.

For each adapter in H8, H9 order, at 96, 128 and 256 KiB in that order, use
100 deterministic stress batches and 100 matched simple twins per size,
plus 10 warmups per size, adapter and shape. Generate in ascending index order
without randomness. Stress H8 with fan-in, repeated IDs and nested attribution.
Stress H9 with nested trees, ordered choices and repeated visible effects.
Twins use simple records or leaves at the same byte size. Batch JSON with
trailing whitespace to fill the remainder. Measure decode, adaptation and
canonical reply encoding with a monotonic clock. Exclude fixture construction,
hashing, launch and scoring. Record peak process RSS (a cumulative high-water
mark), individual input and output digests and times. Report nearest-rank p50,
p95, p99 and maximum for each group. Require every measured replay <250 ms,
no crash or timeout. Preserve any divergence and the first reproducible witness.
A failed check, unavailable replay, missing independent evidence or unverified
proof prevents sign-off. The finite checks do not certify the implementation
against a theorem.
