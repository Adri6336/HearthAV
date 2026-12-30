# Study Protocol & Toolkit Integration Guide — `Unified Threat Detection v1`

**Pre-registration for H8–H14, from typed activity to constrained recommendations**

- **Program** — `Unified Threat Detection v1` (`research/proposals/unified_threat_detection_v1/`)
- **Date** — 30 December 2026 UTC
- **Baseline revision** — `cd18a198dbd7725ff789fb1fd2c4a8d9205a61b6`
- **Companions** — [Scientific report](SCIENTIFIC_REPORT_AND_PROPOSALS.md) · [Literature review](LITERATURE_REVIEW.md) · [Hypotheses](hypotheses.json) · [HearthProof H5](../hearthproof_v1/STUDY_PROTOCOL.md#7-revised-h5-study)

---

## 1. Purpose and study status

The study asks how much a bounded observer can safely conclude about one protected change. It has two outputs, a model verdict and a measurement of how much of the required information the pinned HearthAV interfaces expose. The first cannot substitute for the second.

All suites, targets, counts and directories below are proposed. Counts are design denominators or mathematical predictions. No baseline VM run, implementation, proof acceptance or field result is claimed. The current deliverable is the four-file proposal. Freeze the [register](hypotheses.json) and a measured C0 baseline before implementation.

## 2. Proposed directory layout and comparator

Future work stays outside the shipping tree, following the [research guide](../../SCIENTIFIC_METHODOLOGY_AND_TOOLKIT_GUIDE.md). The following layout is reserved for a separately launched study.

```text
research/unified_threat_detection_v1/
├── state/                 # Working register and append-only run history
├── challenge/             # Reviewer-owned semantics, limits and expected outputs
│   ├── contracts/          # Claims, domains, admissibility and assumptions
│   ├── comparators/        # Locked comparison specifications
│   └── witnesses/          # Independent truth tables and negative controls
├── fixtures/
│   ├── discovery/          # Public examples and diagnostics
│   ├── development/        # Author-visible generators and traces
│   └── sealed/             # Reviewer-only holdout manifest and labels
├── reference/              # Executable specification and proof candidates
├── candidates/             # Independent bounded monitors and baseline adapters
└── evidence/               # Input digests, run metadata, differences and verdicts
```

### Proposed comparator manifest

This example describes the H12 comparison. A freeze replaces all placeholder digests with verified values. A missing digest, missing profile or candidate access to the truth table invalidates a run.

```json
{
  "id": "H12",
  "cycle": "C3",
  "baseline_revision": "cd18a198dbd7725ff789fb1fd2c4a8d9205a61b6",
  "view": "synthetic",
  "query": "completed_protected_change_without_authority_v1",
  "worlds": 16,
  "plane_masks": 256,
  "profiles": ["intact", "eviction", "lost_checkpoint"],
  "closed_bins": 6,
  "expected_rows": 73728,
  "expected_intact_final_positive": 81,
  "max_unsound_rows": 0,
  "max_intact_disagreements": 0,
  "contract_sha256": null,
  "input_sha256": null,
  "oracle_sha256": null
}
```

The reviewer owns the semantics and the labels. The candidate receives only the observation stream and registered configuration. No answer, hidden fact, world index, fixture name, predictable row number or generation seed may enter a feature. Shuffle case order, use opaque handles independent of the truth, and check that paired hidden worlds serialize to identical visible input after canonicalization. Keep scoring keys in the reviewer process.

## 3. Integration with the seven scientific laws

| Law | Study procedure |
|---|---|
| 1 · Falsifiability | Bind each card to its null, comparator, positive control, numerical denominator and failure rule. Record actual baseline coverage and VM timings at C0. |
| 2 · Preserve failed claims | Keep the original card, smallest failing prefix and evidence digest. Mark `REJECTED` or `REVISED` and give a changed proposition a new ID. |
| 3 · Increase difficulty | After saturation, freeze the finite suite as regression evidence. Open a new challenge with an extra actor, delayed authority or overlapping windows. Keep its score separate. |
| 4 · Independent review | Separate specification, implementation and final judgment. Seal the unseen corpus and prove zero digest overlap with author-visible cases. Compare Direct and Phase-2 confined KVM replays where an adapter is executable. |
| 5 · Generalization | For every repaired root cause, require 10–12 new unseen variants and their minimal benign twins. Rerun the original counterexample separately. |
| 6 · Benign twins and latency | Pair grant and denial, fresh and repeated measurement, and known and missing identity. Measure tail latency on benign 96–256 KiB inputs in both modes. |
| 7 · Honest scope | Use inert synthetic records in isolation. Never execute a fixture, enact a recommendation, capture private telemetry or change installed configuration. |

### Independence and reproducibility

Use separate future worktrees for the challenge, candidate and review roles. The reviewer has read-only access to production code, tools and tests. Only the reviewer can open the sealed labels after candidate outputs are committed. The [HearthProof protocol](../hearthproof_v1/STUDY_PROTOCOL.md) describes the proposed independent proof gate. Record exact propositions, dependencies, admitted axioms, tool versions and replay output for each deductive claim. An unavailable verifier leaves that claim open.

The public finite enumerations are exhaustive within their bounds and intentionally reproducible. They are **excluded from unseen generalization rates**. For the additional holdout, reserve at least 12 new case families per card with one minimal twin each. Split by underlying history and generator family before transformations, keep all derivatives together and reject overlaps by SHA-256 of bytes and by canonical family identity. Use novel histories outside the public enumeration for transfer tests. An out-of-domain case must return the specified limitation. Report it separately from in-domain accuracy.

Record the repository and toolchain revisions, host and guest configuration, fixture sizes, seeds, generation order, canonicalization rules, timeouts, warm-up, repetitions, memory cap and digests of all inputs and outputs. Reproduce each deterministic result on two fresh runs. A discrepancy between runs requires investigation before grading.

---

## 4. C0 baseline, observation contract and routing

### Read-only baseline

1. Pin the commit above. Inventory the [Rust mesh](../../../HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs), [Python mesh](../../../HearthAV/src/monitoring/hearth_mesh.py), [conversion layer](../../../HearthAV/src/monitoring/hearth_mesh_bridge.py) and [existing tests](../../../HearthAV/core/crates/hearth-fusion/src/mesh/tests.rs). Freeze both what the sender supplies and what the receiver recovers.
2. Produce a matrix with one row per plane and field. Classify each field as exact, lossy, absent or unverified. Verify units, zero sentinels, versioning, origin binding and loss behavior on minimal pairs. Publish the fraction of queries decidable through the baseline view.
3. Replay the current interfaces only where representable. Record unsupported rows, ranking score, intermediate and final response, and any disagreement. No imputation from synthetic truth is allowed. The baseline has no obligation to implement this proposed policy.
4. Replicate [H5a](../hearthproof_v1/STUDY_PROTOCOL.md#h5a-exact-negative-controls). Store its threshold-20 counterexample separately from the proposed H5b threshold of 100. An unresolved baseline difference blocks claims about the affected revision.

### Representation and time

- A **history** contains an epoch, opaque process generation (epoch, PID, start), opaque object and version, an operation ID, phase, grant scope and validity, and a strict partial order of dependencies. Model grants as complete synthetic decisions. Zero or absent identity is unresolved.
- An **observation** carries plane, observation ID, subject and object references, event time, arrival time, edge type, asserted fact and value, origin or parent references, cue reference and coverage. The laboratory ledger also supplies epoch, authority decisions, origin attestations and coverage boundaries when visible. All extensions stay in research fixtures.
- In the finite experiment bins are half-open UTC minutes. The fixture provides a monotonic-to-UTC mapping. Close each bin at its right boundary plus 50 ms of allowed lateness. Include an arrival exactly at the cutoff. Later arrivals set a diagnostic and trigger reevaluation at the next transition. Never rewrite an earlier verdict. Test one nanosecond on each side of the cutoff.
- Record partial order separately from arrival order. A matching time alone establishes no causal relationship. A complete negative fact requires a certified observation interval. A gap can widen the compatible set. Contradictions produce `invalid` and remain visible through replay.
- Output the canonical facts, supported roots, missing fields, coverage, possible labels, reason, eligibility flags and simulated recommendation. A statistical record has its own host-day, bin, assumptions and status. Never convert a ranking score into a probability.

### Proposed proof obligations

Freeze each statement separately from its executable checks. The following arguments are targets for a future challenge and independent proof replay. A finite test can falsify a general statement. A passing test earns only its stated finite scope.

| Card | Deductive obligation | Independent check |
|---|---|---|
| H8 | A typed adapter preserves each required fact and strict dependency under a generation-preserving map. | Graph comparison and paired defects |
| H9 | Structural induction covers leaves, branch choice and sequencing. Every observed effect requires an execution witness. | Enumerate ordered derivations independently of the abstract interpreter. |
| H10 | Prove preservation for each generator of the relation, then close under composition and inversion. | Check both equivalent and non-equivalent pairs. |
| H11 | Induct over the derivation graph. Union is idempotent, and removing a measurement changes only facts that depend on it. | Recompute each query with individual roots removed. |
| H12 | Prove the initial inclusion, local soundness, preservation by each valid join, widening on eviction and conservative recovery. | Compare every closed prefix with full-history filtering. |
| H13 | For every mixed class construct indistinguishable histories with opposite labels. For other nonempty classes show the label is constant. | Independently enumerate all classes and erasures. |
| H14 | For nonempty support maximize linear loss at an extreme point. Minimize over the allowed actions with the specified tie order. | Compare every policy row, including invalid and disabled modes. |

### Dependency routing

H8 supplies the typed interface. H9 supplies capability constraints. H10 uses both. H11 depends on H8 and independently tests derived reports. H12 uses H8–H11. H13 builds a second oracle from the C0 truth definition without importing H12. H14 consumes their locked outputs. H5b/H5c are required for integrated evidence acceptance only. Repeat H10 across the final decision after C4. A change to identity, mask semantics or query invalidates all dependent results. A loss-only change reruns H14 and the downstream H10 checks. Preserve the original scores and label the changed study.

---

## 5. Evaluation suites for C1 and C2

### H8. Temporal representation

For each of the eight planes prepare 128 valid cases. Cross four activity contexts (single subject, child, object handoff, independent peer), four identity contexts (fresh, PID reuse, object version rollover, epoch rollover), four arrival patterns (ordered, concurrent, reversed arrival with known order, exactly at cutoff) and two support patterns (direct report, attributed relay). A context can include other planes. The designated adapter is scored once. Preserve its actual fact type, including static possibility.

Compare typed nodes, required edges, strict reachability, bin membership, origin labels and coverage with a reviewer-authored graph under a type-preserving bijection. No extra causal path may appear. An unsupported baseline field stays in the separate baseline table.

For each plane pair the 128 cases with 32 defects of each type, balanced across contexts. Remove the only generation binding or the only coverage interval (unknown for the affected fact), insert a strict cycle or give one immutable observation ID two incompatible values (invalid). Include timing boundary probes as additional regression cases. Require 1,024/1,024 graph matches and 1,024/1,024 correct defect outcomes. An always-empty graph fails the first test.

### H9. Capability correspondence

Use the finite grammar below. The two children are ordered and can coincide. Leaves have depth zero. A branch executes one child and a sequence executes both. Count different branch choices separately even when their effect lists agree.

```text
p ::= skip | read | write | seq(p,p) | branch(p,p)
depth(p) <= 2
```

For each leaf return its effect set (empty for `skip`). For either constructor the abstract may-set is the union of the two child summaries. The independent oracle enumerates ordered execution lists, concatenating in a sequence and tagging branch choice. Compare effect sets only after checking the ordered derivation. If $N_d$ counts programs and $D_d$ counts derivations at depth at most $d$, then

$$
N_0=D_0=3,\qquad N_{d+1}=3+2N_d^2,\qquad
D_{d+1}=3+D_d^2+2N_dD_d.
$$

This gives 885 programs and 2,163 derivations. Require each may-set to equal the union over that program's derivations. For each derivation test full visibility and masking of every write (4,326 observations). Require exact recovery of visible effects and both inclusions in H9. A hidden write is unobserved. A static may-write alone never counts as a completed change. Include the two outcomes of `branch(skip,write)` as a minimal pair.

Wrap each program once in an unsupported constructor. Require 885/885 unknown summaries. A generic “all effects” summary fails exactness on the supported grammar. Compare the existing static analyzer only on a documented common subset. No conclusion extends to arbitrary native binaries or scripts.

### H10. Equivalence and invariants

Generate 256 complete bases from 16 world assignments defined in H13 and 16 independent context variants (two generations, two bin placements, two cue histories, two unrelated resource pairs). Give each base a pair of concurrent disjoint activities and a separate ordered handoff. Explicit grant and denial records carry a subject, object, operation and interval.

1. Apply a consistent bijection to opaque identifiers within each type.
2. Swap the arrival of incomparable, disjoint activities in one bin without changing event times, deadlines, shared mutable state or dependencies.
3. Compose these transformations. Invert the renaming for scoring.

Require 768/768 matches at every closed prefix for facts, order, coverage, possible labels and root support. At C4 also compare the same test state, recommendation and reason under identical configuration. Intermediate online emissions before a bin closes are outside this equivalence.

Create two non-equivalent controls per base. Change a grant's subject binding, then separately reverse the order of a witnessed dependency with all other identifiers fixed. Require 512/512 rejected equivalences. Agreement of final actions alone never certifies equivalence. Record cases with changed semantics and unchanged actions.

### H11. Attribution and conservation of evidence

Use 128 bases from eight origin planes, four handoff shapes (direct, chain, fork, join) and four support layouts (single witness, alternative witness, joint requirement, unrelated witness). The reviewer specifies the independent measurement nodes and the derivation rule for each child. Preserve all alternative justifications. Repeated reports of the same originating measurement always share its identifier.

| One variant per base | Expected change in credited origin set |
|---|---|
| Exact duplicate | None |
| Derived cue echo in a different plane | None |
| Independent acquisition with a fresh attested origin | Exactly one new origin |
| Missing origin and no derivation | No new credit, unresolved input |
| Conflicting reuse of an origin | Invalid, suppress affected evidence |
| Restore trusted state and replay the last report | None |

For every resolved origin remove it, recompute dependent facts from the remaining parents, and compare the resulting query label and lost support against an independently evaluated dependency graph. A conclusion with another sufficient witness must survive. A required single witness must disappear. Check that an echo after restore cannot reactivate a consumed origin. Unsupported origins cannot satisfy corroboration.

Require zero discrepancies across 768 cases and all their deletion checks. Require 128/128 fresh increments. Distinguish the active support set from an append-only audit history. No number of distinct roots certifies stochastic independence. Only predicates with an independently justified conditional bound may feed the proposed H5b process.

---

## 6. Composition and identifiability at C3

### Shared finite family

Let $\Omega=\{0,1\}^4$ in the order $(C,P,L,A)$ from the [report](SCIENTIFIC_REPORT_AND_PROPOSALS.md). $Y=1$ only for $(1,1,1,0)$. The four coordinates describe independent questions about the designated operation. For example, a denied request can have a known subject and object even if it never completed. The family assigns no prevalence to any combination.

For the composition test use **synthetic observation channels** numbered 0–7 in [plane order](../../../HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs#L82). Channels $j$ and $j+4$ report coordinate $j$ for $j=0,1,2,3$. This artificial assignment exercises every mask, including redundancy. It confers no capability on the corresponding production sensor. In particular a static summary cannot certify completion in the baseline view. Run this experiment without unobserved side information, extra correlations or answer-dependent masks.

### H12. Prefix composition

At C0 the reviewer freezes the following schedule. Use all 256 masks of enabled channels, including none. Report a coordinate when **either** paired source is present. Reports from the two sources agree when both are present. Each delivery carries an attested origin. An absent source is unknown. A planned mask is distinct from unexpected telemetry loss.

| Closed minute | Transition |
|---|---|
| 1–4 | Present the paired reports for $C,P,L,A$ in order, one coordinate per minute. Save a checkpoint after bin 4. |
| 5 | Apply the profile transition below. On a valid state, repeat the latest available non-$C$ report as a derived echo, if any. |
| 6 | Close an otherwise idle bin and output the final result. No new structural fact arrives. |

Use a candidate limited to four coordinate slots and eight direct measurement origins per query, plus fixed coverage, checkpoint sequence and diagnostic flags. Compare to an independently written reference that retains the full prefix. These are laboratory limits. The production [cause ring](../../../HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs#L75) is a separate benchmark.

| Profile | Transition at minute 5 | Required behavior at minutes 5 and 6 |
|---|---|---|
| Intact | Restore trusted state once with its last consumed sequence. | Match the full reference exactly. |
| Eviction | Discard all support for $C$ and flag the gap. | Match a reference with $C$ erased. The compatible set must contain the intact set. Prohibit a hold. |
| Lost checkpoint | Simulate an unverifiable checkpoint on restart. | Stop with unknown, no credited evidence and a recovery diagnostic. Treat all 16 worlds as possible. Prohibit a hold. |

Before minute 5 all profiles match. Compare every prefix, even if an earlier prefix already supported a negative. Compute compatible worlds by direct filtering in the oracle and by local constraint composition in the candidate. Require exact agreement with each profile's expected output, the true world retained and no unsupported definite answer or new hold permission. Check the base case and the inductive step for every transition type in the proposed proof.

The denominator is $16\times256\times3\times6=73{,}728$ prefix rows. A complete intact replay has 81 positive **final** rows across 4,096 world-mask pairs. All four coordinate pairs must be observed in the one positive world. Each pair has three nonempty choices. Both degraded profiles have zero final positives. A single violation fails this test. A missing row makes the run incomplete.

The predicted final census gives an additional check on both overconfidence and unnecessary abstention. Each row counts all 4,096 world-mask pairs once.

| Final profile | Positive | Negative | Unknown |
|---|---:|---:|---:|
| Intact | 81 | 3,471 | 544 |
| Eviction | 0 | 3,096 | 1,000 |
| Lost checkpoint | 0 | 0 | 4,096 |

For each coordinate, five of the eight combinations of its truth bit and two channel flags leave a positive possible. Two have neither channel enabled and three reveal the favorable value. Hence $5^4=625$ intact pairs still admit a positive, of which 81 are decisive. Erasing $C$ gives $8\cdot5^3=1{,}000$ unresolved pairs.

### H13. Identifiability

An independent enumerator projects each of 16 histories through every one of 16 **coordinate** masks. Group the 256 rows by the visible four-symbol key over `0`, `1` and `?`. Exclude latent world identity, producer identity and row order. Each key denotes its entire compatible set. The H12 comparison strips redundant channel names only after validating their consistency.

| Label set | Distinct keys | Required explanation |
|---|---:|---|
| Positive only | 1 | All four coordinates agree with `1110`. |
| Negative only | 65 | At least one visible coordinate conflicts with `1110`. |
| Mixed | 15 | A proper subset of the positive coordinates is visible and none conflicts. |
| Invalid | 4 extra controls | For each coordinate present two contradictory complete claims about the same immutable event. |

Save a positive and a negative witness for each mixed key. Flip a hidden coordinate of the positive world to construct its twin. For each of the four keys missing exactly one fact, reveal the fact in each twin and require opposite definite answers. Compare every single-coordinate erasure of a visible value. Removing information can only enlarge the possible set. Contradictions belong to a separate invalid-input suite. Never derive a positive by first deleting a conflict.

Require exact classification and zero coarsening failures. Join the intact final H12 mask results to this independent census by visible key. H12 counts redundant channel masks while H13 counts distinct observations. For each additional query proposed later, publish the analogous witness pairs or a proof that no such pair exists in its stated domain.

---

## 7. Decision experiment at C4

### H14. Response selection

The three outputs are **record**, **review** and **recommend a reversible hold**. They are symbols in an isolated decision table. No action runs, no notification is sent and no state is written to an endpoint. In Off mode “record” means a row in the external scoring harness only.

First apply the hard constraints. Off allows only record. Shadow permits record and review. Adaptive and Strict permit those two and can add a hold recommendation **only** for a definite positive and four true flags.

| Flag | Required evidence |
|---|---|
| Complete | All required facts are certified, with no unresolved gap, conflict, clock error or recovery fault. |
| Corroborated | At least two distinct attested measurement origins from at least two planes support the query. Echoes cannot qualify. |
| Eligible subject | The subject is outside all protected and exempt categories. An unresolved exemption blocks eligibility. |
| Statistical certificate | The single H5b test for the same host-day and predeclared scope has a confirmed crossing under H5c's conservative decision rule. |

For invalid input preserve the diagnostic and choose review whenever enabled, otherwise record. For unknown preserve both possible labels. In all valid cases minimize the worst loss over compatible labels. Break ties in the order record, review, hold. These restrictions describe the experiment only. They confer no authority over the [production policy](../../../HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs#L1286).

| Recommendation | Predicate false | Predicate true |
|---|---:|---:|
| Record | 0 | 10 |
| Review | 1 | 3 |
| Recommend a reversible hold | 30 | 1 |

The entries are dimensionless assumptions. Repeat with the true-column hold cost changed to 3 (tie) and 4 (dominated). Compare a candidate decision function with a reviewer who enumerates every allowed action and every point mass on the compatible labels. The excess loss is the chosen action's worst loss minus the best allowed worst loss. For invalid inputs score the diagnostic rule separately.

**Policy suite.** Cross four label states, four modes, all 16 assignments to the flags and three cost schedules. Include logically inconsistent flag combinations to test fail-closed precedence. Require zero forbidden recommendations, tie errors, changed labels or positive excess loss on 768 rows. Exactly two rows recommend a hold at nominal cost, one per eligible mode. Neither sensitivity schedule permits an optimal hold under the tie rule. Compare record-only and review-when-enabled baselines on identical rows and report their excess loss.

**Integrated suite.** Use one precommitted query per independent synthetic host-day. Cross each of the 16 worlds with all 64 six-minute paths of [H5b's shared-source example](../hearthproof_v1/STUDY_PROTOCOL.md#h5b-conditional-evidence). Use the intact, all-channel profile, Adaptive mode, an eligible subject, distinct structural origins and nominal costs. Restore the statistical state with the structural checkpoint. These are separate experiments, never 1,024 concurrent tests on the same host.

- For each minute use one new binary draw shared by all eight planes. A duplicate delivery of that draw adds no measurement. Under every synthetic benign world the draw is independent of the past with probability $1/4$. For the positive world use $3/4$ as a stipulated alternative. The draw has full support under both labels. It supplies no missing structural fact. Keep the statistical draws separate from the structural roots.
- Set $q=1/4$, $\lambda=2$ and all weights to $1/8$. A hit multiplies the process by $5/2$ and a miss by $1/2$. After six minutes all factors are neutral to minute 1,440. Use one update per minute, including after restore. Only six hits cross 100. Weight the paths under the specified laws to obtain crossing probabilities $1/4096$ and $729/4096$. These probabilities describe the statistic before the structural gate.
- Score the recommendation at minute six. Require 960 records for negative worlds, 63 reviews for positive noncrossings and one hold recommendation for the all-hit positive path. The row counts enumerate paths **without** probability weights. Require zero executed actions. Negative worlds with six hits must remain negative.
- A simulated certificate tests the policy table alone. Integrated acceptance requires the H5b theorem under the stated law, H5c implementation checks, a matching checkpoint, and agreement through the final H10 replay. Report unavailable prerequisites as blocked. No operational guarantee follows from this control.

### End-to-end transfer check

Before accepting H14, replay 12 linked cases through H8–H14. Use `branch(skip,write)` with the same static may-write summary in all cases. Cross the two execution paths, two authority decisions and three visibility conditions. Set $P=L=1$. The laboratory supplies an explicit completed-change bit for the selected subject and window, including a certified no-change result for `skip`. A static summary alone cannot supply either bit.

| Visible decision and completion | Positive | Negative | Unknown |
|---|---:|---:|---:|
| Both present | 1 | 3 | 0 |
| Hide authority and all its derivatives | 0 | 2 | 2 |
| Hide completion and all its derivatives | 0 | 2 | 2 |

For each case also rename the subject consistently, swap two unrelated observations in one bin and relay a visible report once. Remove derived copies of every masked fact **before** serialization. For indistinguishable twins require identical visible records under renaming. Reject any extra credited origin, leaked branch choice or changed answer. Run in Adaptive mode without a statistical certificate. Require seven records, five reviews and zero holds on the original 12 cases, with identical outputs on the transformed cases. Score these separately from the 1,024 statistical rows.

Then project the same cases through the C0 field matrix. Use the real plane contracts, with the static summary describing capability and the kernel observation limited to its evidenced phase. The other six planes may supply only their documented facts. Record the number of the 12 queries still decidable and the first missing witness in each lost decision. A missing mapping is a measured transfer gap. Any unsupported definite answer fails the adapter. Report zero transferable conclusions if that is what the evidence supports.

---

## 8. Scoring, review and graduation

### Evidence report

For every suite publish expected, attempted, completed, correct, failed, unsupported, unknown and invalid counts with explicit denominators. Status counts and correctness are separate axes. Preserve the earliest divergent prefix, expected and observed values, input digest, assumptions in force and minimized reproducer for every failure.

- **Soundness** counts definite labels inconsistent with a compatible history. Require zero. Also report the number of definite labels, including the case of zero coverage.
- **Decisive coverage** divides definite results by valid queries. **Missed decisions** count unknown results on oracle-decisive queries. Separate expected losses due to masking from avoidable losses. Never count unknown as a correct negative.
- **Baseline transfer** reports exact, weaker, conflicting and unsupported outcomes per field and per plane. Keep all intended queries in the baseline denominator. A zero denominator is unavailable.
- **Efficiency** uses 100 inert stress fixtures at each of 96, 128 and 256 KiB in each VM mode. Include large fan-in, repeated IDs and nested benign records, with matched simple twins. After 10 warm-up replays, report nearest-rank p50, p95, p99, maximum elapsed time and peak memory by size and mode. Require every measured adapter replay below 250 ms, zero crashes and zero timeouts for adapter graduation. Measure theorem checking separately.
- **Generalization** reports whole-family outcomes, including benign twins. Require zero invariant violations and zero unjustified hold recommendations on the independent in-domain holdout. Never pool transformed siblings as independent samples. Exhaustive finite counts need no confidence interval. No empirical deployment rate can be inferred from balanced synthetic rows.

### Decision record

| Review outcome | Conditions |
|---|---|
| `ACCEPT` | All mandatory counts, positive controls, scope checks and proof obligations for the stated claim pass independent replay. Report the supported verification level. |
| `REJECT` | A valid counterexample falsifies a claim, even if average performance improves. Preserve the witness. |
| `REVISE` | A change in assumptions, cost, representation or target is necessary. Retain the prior card and open a successor. |
| Inconclusive or blocked | Missing input, tool, independent review, proof, trace, timing record or dependency. Keep the affected card open and record the reason. |

### Graduation checklist

1. Freeze the C0 matrix and independent challenge. Sign off H8–H11 with holdout and minimal-pair evidence. Repeat every repaired root cause under Law 5.
2. Cross-check H12 and H13 after both outputs are locked. Publish all ambiguity witnesses, degraded outcomes and baseline gaps, including zero-coverage strata.
3. Verify H14 and downstream H10 separately for the table and the integrated experiment. Archive the exact H5 version, assumptions, crossing decision and interval status.
4. Keep the evidence bundle outside the shipping closure. The [HearthAudit ADR](../../../HearthAV/docs/adr/0004-hearthaudit-v1-epistemic-auditing.md) and [external base-rate protocol](../../../benchmarks/systemwide-efficacy/protocols/P2_WILD_BASE_RATE_AND_TESSERACT.md) continue to govern wider claims. Leave the global audit verdict unchanged.
5. Treat a future production change as a separate engineering proposal under [DEVELOPMENT.md](../../../DEVELOPMENT.md) and [ADR-0002](../../../HearthAV/docs/adr/0002-polyglot-three-regime-parity-and-tcb-freeze.md). Route concrete files through HearthScale, check the applicable parity, contract, ADR and generated-document gates, and require independent review. No runtime change is authorized by a model result.
