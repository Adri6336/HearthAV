# Scientific Research Report & Proposal Paper — `Unified Threat Detection v1`

**A Unified Mathematical Theory of Threat Detection for HearthAV**

- **Program** — Pre-session scientific feasibility proposal (`research/proposals/unified_threat_detection_v1/`)
- **Date** — 30 December 2026 UTC
- **Baseline revision** — `cd18a198dbd7725ff789fb1fd2c4a8d9205a61b6`
- **Scope** — H8–H14, eight observation planes, one finite threat predicate and offline decisions. All seven hypotheses are `PROPOSED`. The planned study adds zero privileged runtime code.
- **Companion dossiers** — [Literature review](LITERATURE_REVIEW.md) · [Hypothesis register](hypotheses.json) · [Study protocol](STUDY_PROTOCOL.md)
- **Related program** — [HearthProof v1](../hearthproof_v1/SCIENTIFIC_REPORT_AND_PROPOSALS.md) supplies the proposed verification method and a separate statistical test.

---

## 1. Abstract and research question

A scanner reports that a program can write. A kernel sensor reports that a write completed. A second detector repeats the kernel report. Even together, these facts leave open whether the write changed a protected object without authority. The answer depends on which process, object version and authorization decision the reports refer to. An endpoint that lost the authorization record may have to leave the question open.

**Research question.** Can HearthAV translate eight partial views of a host into a single account of what happened, preserve every justified distinction through bounded processing, and recommend a proportionate response when several explanations remain possible?

We propose a common mathematical object, the set of histories consistent with a closed observation prefix. Static analysis constrains the possible histories. Provenance explains which observations support those constraints. Composition combines compatible observations. Identifiability determines what can be known. Decision theory then selects among permitted actions. The result should explain both a positive conclusion and a refusal to decide.

The first experiment uses an intentionally narrow predicate. For one designated subject, object version and time window, did a completed change affect a protected object under that subject's identity without valid authority? A positive answer does not establish malicious intent. A negative answer clears only that question. The value of this first case is that one missing fact can change the correct answer even when every other observation agrees.

### One trace, two possible histories

| Step | Visible to the observer | Consequence |
|---|---|---|
| 1 | A static summary permits writing. | Execution remains open. |
| 2 | A completed change, the protected object version and the responsible process generation are linked. | The change is attributable. Authority remains open. |
| 3 | A second plane echoes the completion report. | No new measurement enters the support set. |
| 4 | The authorization feed is unavailable. In one history a valid grant covered the event. In the other an explicit denial applied. | The same observation admits opposite answers. A definite label would fail in one history. |
| 5 | A complete, time-bound decision record for this exact subject and object becomes available. | A grant resolves this predicate negatively. A denial resolves it positively. Any recommendation still passes separate policy and evidence checks. |

This pair is a discovery example. Independent tests must use fresh fixtures. The [protocol](STUDY_PROTOCOL.md) specifies a second, fully enumerated experiment with fixed bins and expected counts.

---

## 2. Readiness audit at `cd18a198`

[HearthMesh's plane enum](../../../HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs#L82) supplies the vocabulary. The following interpretations are candidate research contracts. A producer must document which claims its actual records support.

| Plane | Existing source family | Question for a typed observation | A distinction to retain |
|---|---|---|---|
| Static | HearthProbe / HearthGate | Which operations may this artifact perform? | Capability vs execution |
| Kernel | eBPF and fusion rules | Which operation reached which phase? | Request vs completion |
| Memory | HearthMem | Which process generation owns a mapping? | Mapping vs use |
| Network | HearthWall | Which endpoint and session produced this record? | Shared peer vs shared actor |
| Deception | Canaries and decoys | Which verified trap was touched? | Fresh measurement vs repeated report |
| Intent | HearthShell | Which pre-execution action was observed? | Proposed action vs authorization |
| Immune | HearthImmune | Which state change or derived score was recorded? | Observation vs accumulated state |
| Integrity | HearthBoot / CrossView | Which views and epoch support the check? | Inconsistency vs missing coverage |

### What can be reused

| Baseline surface | Reusable evidence | Open obligation |
|---|---|---|
| [Rust observations and edges](../../../HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs#L154), [Python observations](../../../HearthAV/src/monitoring/hearth_mesh_rules.py#L388), [alert conversion](../../../HearthAV/src/monitoring/hearth_mesh_bridge.py#L508) | Plane, process start, lineage, artifact and peer tokens, cause, cues and loss flags | Measure which fields survive each adapter, including zero and absent values. |
| [Static capability analysis](../../../HearthAV/src/scanning/hearthprobe_acg.py#L1415) and [causal bridges](../../../HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs#L1277) | Examples of summaries and inferred links | Define what a summary overapproximates and what evidence establishes a handoff. |
| [Cause handling](../../../HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs#L1006), [ingestion](../../../HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs#L1505) and [checkpointing](../../../HearthAV/core/crates/hearth-fusion/src/mesh/checkpoint.rs) | Bounded storage, cue correlation and recovery mechanisms | Show which facts survive replacement, timeouts and recovery. |
| [Rust response selection](../../../HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs#L1286), [cluster](../../../HearthAV/core/crates/hearth-fusion/src/mesh/cluster.rs), [Python ingestion](../../../HearthAV/src/monitoring/hearth_mesh.py#L1559) | Modes, corroboration and later response logic | Compare the final emitted recommendation as well as intermediate scores. |
| [Audit schema](../../../HearthAV/tools/audit_lab/schema.py#L495) and [efficacy kit](../../../benchmarks/systemwide-efficacy/README.md) | Existing evidence requirements | Preserve the A8 external-evidence requirements and keep model results separate. |

The inspected observation structures do not provide a complete transaction-level authorization history, an authoritative origin ledger or certified per-minute coverage for all producers. The study therefore has **two views**. A laboratory view supplies explicit synthetic facts with known semantics. A baseline view exposes only information recoverable from the pinned interfaces. Report the gap for each field and each conclusion. Never fill a baseline gap from the fixture's hidden answer.

---

## 3. Mathematical and epistemic framework

### Histories, projections and answers

Fix a query $q$ before opening any trace. Let $\Omega$ be the registered family of histories. A history contains versioned entities, activities, a strict partial order of dependencies, and records of which observations were available. For plane $i$ at closed minute $t$, $\pi_{i,t}$ projects the part visible under the declared reporting and loss schedule. A closed prefix ends when the experiment's event-time watermark passes the bin and its permitted lateness. The monitor sees the prefix only. A later correction is recorded as a new transition.

For an observation $o$ let $\Gamma_t(o)$ contain every history in $\Omega$ consistent with the visible facts and the reporting contract. A missing predicate places no constraint on that coordinate. A contradiction has an empty set of explanations. Define

$$
Y_q(w)=C(w)\land P(w)\land L(w)\land\neg A(w),\qquad
S_t(o)=\{Y_q(w)\mid w\in\Gamma_t(o)\}.
$$

Here $C$ means a completed change, $P$ protection of that object version, $L$ a verified link to the designated subject generation and $A$ a valid grant for the operation at the event time. A visible $A=0$ requires a complete negative authority decision. An absent record leaves $A$ unspecified.

| $S_t$ | Report | Meaning for the query |
|---|---|---|
| $\{1\}$ | Positive | Every compatible history satisfies the predicate. |
| $\{0\}$ | Negative | Every compatible history rules it out. |
| $\{0,1\}$ | Unknown | The observer cannot distinguish opposite answers. |
| $\varnothing$ | Invalid | No registered history explains the input. Retain the diagnostic. |

A missing authority record leaves the result unknown **only if the other facts still permit a positive**. For instance, a certified $C=0$ suffices for a negative even with $A$ missing. This distinction prevents an always-abstaining monitor from passing.

### The proposed composition theorem

Suppose each local constraint $K_{i,t}$ contains the true history, identities refer to the same generations and every join preserves those meanings. The reference intersects these constraints. A bounded implementation may forget information, provided it can establish

$$
w_{\mathrm{actual}}\in\Gamma_t(o)=\bigcap_{i=1}^{8}K_{i,t}
\ \subseteq\ \widehat\Gamma_t(o).
$$

If the bounded set has a singleton label set, the true history has that label. This follows by inclusion. The substantive proof obligation is to maintain the inclusion across **each transition**, including eviction, joining a derived report and resuming a checkpoint. A contradiction or failed trust check takes a separate diagnostic transition. It cannot authorize an intervention through vacuous truth.

This argument addresses structural inference. [HearthProof H5b](../hearthproof_v1/STUDY_PROTOCOL.md#h5b-conditional-evidence) addresses a different question, the chance of ever crossing an evidence threshold under a specified benign law. The structural condition can be known even when no such law is available. Conversely, crossing the threshold cannot supply a missing authorization record.

### Evidence levels and ownership

| Component | Role | Limits of the claim |
|---|---|---|
| Unified Threat Detection | Specify histories, observation contracts, equivalence, attribution, identifiability and decision loss | Guarantees are relative to a declared domain and observable facts. |
| HearthProof | Review immutable challenges, check proofs and test numerical implementations | H5a preserves the failed score guarantee. H5b and H5c govern any statistical certificate. |
| HearthMesh | Supply the pinned implementation for read-only comparison | A missing mapping is reported explicitly. A research policy never overrides a live rule. |
| HearthAudit | Assess empirical claims and retain uncertainty | No metric, ledger entry or global verdict changes in this study. |

Use [HearthProof's strata](../hearthproof_v1/SCIENTIFIC_REPORT_AND_PROPOSALS.md) conservatively. V0 covers measured replays. Reserve V1 for fully checked finite bounds with a recorded model-checking scope. A V2 target needs the deductive reference and the required independent differential evidence. V3 needs a code-to-specification proof. Passing the small enumerations below alone earns no V2 or V3 designation. Axiom A8 continues to require external evidence for field prevalence, physical hardware and human outcomes.

---

## 4. Four research pillars and seven hypotheses

### Pillar 1 · A common meaning for events

#### H8. A typed temporal graph

Represent each activity once and connect it to the entities it uses, creates or changes. Represent reports as observations of activities with their own source, coverage and dependency records. Identity includes an epoch and a generation. A bare PID, shared peer or reused artifact identifier cannot establish a causal edge. Clock order constrains possible histories. Establish a handoff through a typed witness such as a matching object version.

**Claim.** For the supported domain, each adapter preserves required facts and order up to a typed bijection. Unsupported inputs retain uncertainty. Conflicting identities or cyclic strict dependencies are invalid. The comparator must recover every required edge in 1,024 complete cases and correctly handle 1,024 paired defects. The baseline field audit must expose which of these obligations would require new information.

#### H9. Static and runtime correspondence

Let $p$ be a program in a finite effect language, $\rho$ a legal execution and $O$ its observation. Define three sets over the same typed operations.

$$
\mathrm{Observed}(O)\subseteq\mathrm{Executed}(\rho)
\subseteq\mathrm{May}(p).
$$

The first inclusion depends on sound reporting. The second follows from the proposed abstract interpretation by induction on the program. Exact coverage gives equality on the left. Branching shows why equality on the right can fail for a particular run. Enumerate 885 programs and 2,163 execution derivations, including branches with unchosen writes. An unsupported construct must widen the summary to unknown. A discrepancy between an observation and the summary initiates review of the contracts.

### Pillar 2 · Invariance and attribution

#### H10. Behavioural equivalence

Generate a relation from typed renamings and swaps of independent, incomparable activities within the same closed bin. Preserve object generations, role, grant binding, validity interval, coverage, cue dependencies and resource conflicts. Require equality of canonical facts and evidence support at each closed prefix, modulo the renaming. With the same configuration and test state, the downstream decision must also agree.

The relation is defined before either verdict is computed. A change in authority or a reversal of an actual dependency must be detectable by the relation checker even when both inputs happen to produce the same recommendation. Test 768 equivalent pairs and 512 controls.

#### H11. Attribution and conservation of evidence

Define $R(e)$ as the set of attested **measurement origins** supporting report $e$. A direct observation contributes its origin. A derived report inherits the union of its parents' sets. Hence $R(e)\cup R(e)=R(e)$. Repeating, forwarding or restoring a report cannot manufacture another origin. A genuinely new measurement contributes its own origin even if another plane requested it. A request by itself contributes none.

For each origin, remove that measurement and recompute all dependent derivations. Record which conclusions change, including cases with alternative support. The explanation is relative to this dependency model. It gives no general claim about the cause of a user's behavior. Distinct roots may share a statistical driver. H5b still requires conditional calibration. Test 768 cases and require all 128 fresh controls to add support.

### Pillar 3 · What follows from partial views

#### H12. Local-to-global detection guarantees

Test the inclusion in Section 3 over every subset of the eight planes and every closed prefix in six bins. Distinguish the unbounded reference, a bounded monitor with intact recovery, deliberate loss of retained facts and an unusable checkpoint. A loss transition may remove a permission. It can never supply a new one. An intact bounded replay must give the same labels as the reference. This last condition rules out a monitor that forgets everything.

In the finite laboratory model two sources can report each of four facts. There are three nonempty masks for each pair. Only one of the 16 worlds has a positive label, so exactly $3^4=81$ of its final intact views identify a positive. This is a predicted count for the synthetic projection. Measure the actual baseline mapping independently.

#### H13. Identifiability under incomplete observation

Partition histories by the observation available to a decision rule. If a class contains two histories with opposite labels, any rule that returns a definite label for that observation will be wrong in at least one of them. Randomization cannot guarantee zero error on both. A rule that answers exactly on nonempty single-label classes is therefore maximally decisive among sound rules on this family.

There are $3^4=81$ observable keys when each fact can be true, false or hidden. Of these, one forces a positive answer, 65 force a negative and 15 are mixed. The [protocol](STUDY_PROTOCOL.md#h13-identifiability) asks for witnesses for all 15 mixed classes and tests whether disclosing one critical fact restores certainty. These 81 keys and H12's 81 positive masks count different objects.

### Pillar 4 · Action under uncertainty

#### H14. Optimal constrained response

For each valid observation construct the allowed set $D(o)$ **before** optimizing. Let $\Delta(S)$ contain every probability distribution supported on the compatible labels. The proposed policy chooses

$$
a^*(o)\in\arg\min_{a\in D(o)}
  \max_{p\in\Delta(S_t(o))}\sum_{y\in S_t(o)}p(y)\,\ell(a,y).
$$

Because the objective is linear in $p$, the inner maximum is the largest allowed column loss for that action. Break ties toward the less disruptive option. Handle invalid inputs separately. The [loss table and hard constraints](STUDY_PROTOCOL.md#h14-response-selection) are experimental values. They require independent review before any broader use.

In the running example, with review enabled, a missing grant record gives worst-case losses of 10 for recording and 3 for review. A valid grant makes recording optimal. A denial makes a reversible hold recommendation eligible only if all corroboration, scope, safety and H5 conditions also hold. The label stays visible regardless of the action. All recommendations remain offline.

Test the decision rule on 768 policy rows. Separately, join 16 worlds with the 64 paths of HearthProof's six-minute control. Require one positive hold case in those 1,024 integrated rows. If the statistical certificate is unavailable, integrated acceptance remains open. The finite decision rule can still be tested with explicitly simulated inputs.

The [end-to-end transfer check](STUDY_PROTOCOL.md#end-to-end-transfer-check) sends a single branching program through all seven hypotheses. It asks whether the distinction between a possible write and a completed one survives a missing decision record, a copied alert and a change of identifiers. The expected laboratory result is one positive, seven negatives and four unknowns across 12 cases. The number still decidable through the real interfaces is an open measurement.

### Phased rollout and dependencies

| Cycle | Cards | Exit condition |
|---|---|---|
| C0 | Baseline and independent challenge | Freeze laws, mappings, comparators, hidden labels, controls and budgets. Reproduce the H5a distinction between ranking and statistical evidence. |
| C1 | H8, H9 | Validate adapters and finite semantics. Publish the baseline gaps. |
| C2 | H10, H11 | Test admissible transformations and provenance. Freeze the interface to H5b. |
| C3 | H12, H13 | Separately implement prefix composition and the class census. Compare them only after locking both. |
| C4 | H14 and downstream replay | Test constrained decisions, repeat H10 through the final output and check integrated evidence against H5b/H5c. |

H5b's synthetic control needs only its own specified stochastic process. H8–H13 can be studied without first proving a field calibration result. This keeps the two research programs independently falsifiable. The [register](hypotheses.json) is the status record. The [protocol](STUDY_PROTOCOL.md) defines the denominators and acceptance rules.

---

## 5. Limitations and failure modes

- **Incorrect world family.** A proof can be exact while omitting the actual history. Preserve every observed counterexample outside the model. Version any expansion and repeat the affected comparisons.
- **Missing authority.** A benign role, an intent hint and an unseen grant are insufficient to certify authority. If the baseline lacks the required fact, publish the resulting loss of coverage. Do not impute grants from user behavior.
- **Finite state.** A monitor can satisfy the inclusion by returning unknown too often. Report decisive coverage, missed decisive opportunities and resource costs per plane mask. Intact agreement and fresh-witness controls are mandatory.
- **Shared faults.** Two reports can share upstream errors. Attribution, independent implementation and conditional statistical validity each need separate evidence.
- **Usefulness.** The costs are illustrative, the protected-change predicate is narrow and the experiment has no population base rate. A mathematically optimal decision for this table may be undesirable to users. No trial here measures willingness to accept disruption.

## 6. Conclusion

The proposed unifying principle is that **every assertion and every response must be traceable to what the observation actually distinguishes**. The first deliverable would be a small reference model that can exhibit its witnesses, explain its uncertainty and identify the smallest missing fact. A defensible negative result would be equally useful. It could pinpoint a missing authorization record or a lossy handoff that prevents HearthAV from justifying a stronger conclusion, even with a better ranking score.
