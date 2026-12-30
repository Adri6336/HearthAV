# C1 · Independent public challenge

The [study](../../../proposals/unified_threat_detection_v1/STUDY_PROTOCOL.md)
§§3–5 and [H8–H9 register](../../../proposals/unified_threat_detection_v1/hypotheses.json)
define the finite claims. The candidate interface was frozen at `fadde848`.
The independent [proof obligations](PROOF_OBLIGATIONS.md) were registered at
`90b665ff`. [Manifest](manifest.json) and grader freeze `ab73af38` binds
both request and truth streams. Initial adapter source was developed in
parallel and committed before the final truth lock. The reviewer had seen
only the interface and no implementation or outputs. The lock preceded
the harness freeze and first public replay.

The generators are reviewer-owned. The candidate reads only the exported
requests. All truth, joins, dimensions, keys and labels remain outside the
candidate process. The outputs are committed before scoring. These are public
finite checks. They do not use the C0 reserve or measure unseen performance.

## Reproduce

From the repository root use a fresh output directory. The two digest
variables must come from the independently published candidate commitments.
The generation, oracle checks and scoring require only Python 3.10+.

```sh
review=research/unified_threat_detection_v1/c1/review
python3 -IBS "$review/test_challenge.py" -v
python3 -IBS "$review/challenge.py" verify
python3 -IBS "$review/challenge.py" export --output /tmp/c1-input
python3 -IBS "$review/score.py" --input /tmp/c1-input/challenge.jsonl \
  --replies replies.jsonl --sha256 "$reply_digest" --output public-score.json
python3 -IBS "$review/static_score.py" --static static.jsonl \
  --sha256 "$static_digest" --output static-score.json
```

JSON lines use ASCII escapes, sorted keys, compact separators, no nonfinite
values and one LF per row. The SHA-256 inputs include those line endings.
`challenge.py` builds each reviewer tuple as a key, visible request and
expected answer. The public stream contains only the middle element.
Within the four API batches the order is the byte ordering of SHA-256 of
`hearth-c1-public-order-v1/{api}/{index}` in generation order. The opaque
handle namespaces are allocated separately by a digest permutation and
carry no score or ordinal. No serving process needs the generation recipe.
The grader checks every field using canonical bytes, including Boolean versus
integer, exact list order and absence of extraneous fields. A bad commitment,
input mismatch, incomplete transcript or invalid encoding stops grading.

## H8 · history before projection

[The history generator](h8_truth.py) fixes five distinct operations before
constructing the event list. Operations a → b → c have two typed direct
edges and exactly one additional reachable pair a → c. Operation d has no
dependency, even with identical timing. A historical report h exercises
the prior generation or object version. The focal subjects distinguish
a single process, a child, an object handoff and an independent peer.
In the attributed layout, operation c has a direct report and its relay.
Both retain the same credited origin. Their attribution adds no activity edge.

Each of eight planes has all 128 cells of the 4 × 4 × 4 × 2 crossing.
The 128 paired defects use an index modulo four, balanced to 16 of each
kind per support layout per plane. Change the sole start token on b to zero,
erase b's only certified interval, add c → a, or supply the opposite Boolean
under the same immutable b report ID. The first two withhold a complete
graph, the last two are invalid. A separate 64-row table exercises events on
both sides of a minute boundary, inclusive deadlines, delayed transitions,
nonintegral clock offsets and negative UTC. These rows are excluded from the
1,024 graph and 1,024 defect denominators.

The [tests](test_challenge.py) independently recover closure and timing from
serialized inputs, check the actual factors and verify one change per pair.
The always-empty graph control matches 0/1,024. Every graph, defect and timing
probe must match. No claim follows about unsupported production fields.

## H9 · executions before summaries

[The operational oracle](h9_truth.py) steps a worklist of pending statements,
accumulated choices and ordered executed effects. Different derivations
survive even when they yield the same list. Program counts at depths 0, 1,
2 are 3, 21 and 885. Corresponding derivation counts are 3, 30 and 2,163.
An initial self-test transcribed 21 as the depth-one derivation count. The
test was corrected against the recurrence. The frozen enumerator and both
digests were unchanged.

The static answer is the set union of each program's complete derivations.
The 885 answers contain 19 empty sets, 183 reads only, 183 writes only and
500 with both effects. A constant all-effects control therefore fails 385.
The grader compares 2,163 executions in order, all 4,326 observations, each
summary, and 885 unsupported wrappers. It also checks the candidate's own
unions, order, multiplicity, visibility and both inclusions. Only completed
visible records reach observation. The 4,326 observations collapse to 31
distinct visible requests. The two paths of `branch(skip, write)` demonstrate
that absence of a visible write cannot resolve what happened.

[The static comparator](static_score.py) separately binds the 885 program and
inert lowering digests in task order. It never executes or imports fixture
syntax. It maps skip to pass and read/write to the registered dummy Path
methods, concatenates sequence children, and renders a fresh conditional at
each branch using its left/right address. Compare each baseline on possible
effect sets only. The public specialized ACG output has no general effect-set
contract. Baseline differences are reported separately from H9 acceptance.

## Decision limits

Require all registered primary checks, negative controls and separate
regressions. Compare two independent Direct host replays and both modes on
two fresh confined-lab boots. Preserve first discrepancies and report absent
or unsupported layers. Assess the proofs and efficiency evidence separately.
No score here alone establishes a proof, a deployed scanner claim, unseen
generalization, or acceptance of H10–H14.
