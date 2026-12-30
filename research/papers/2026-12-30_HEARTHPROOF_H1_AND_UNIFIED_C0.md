# What can HearthAV prove from an observation?

**HearthProof v1 C0 and H1 · Unified Threat Detection v1 C0**

30 December 2026 UTC · Research branch `codex/hearthproof-unified-c0-h1`

[HearthProof decision](../hearthproof_v1/FINAL_REPORT.md) · [Unified decision](../unified_threat_detection_v1/FINAL_REPORT.md) · [Reproduction](../hearthproof_v1/README.md)

## Abstract

Two programmes examined a single decision from different directions. What must be true for a response to be justified, and can HearthAV observe those facts? A Lean verifier checked two conditional statements against an independently frozen challenge. In the final review it rejected all 48 invalid submissions, accepted 26 valid controls and accepted the reference. Separately, eight of twelve synthetic authorization questions were decidable with laboratory evidence. None remained decidable through the measured production interfaces. A finite replication also disproved an unrestricted mean-one interpretation of the current evidence mixture. These findings support a development sequence in which every proposed action specifies its witnesses, the evidence sources for those witnesses and the response to missing information.

## One operation, two outcomes

Consider a completed write to a protected object by a verified process generation. In one world the actor has authority. In another, the authority record establishes that the actor lacks it. Should the system make the same decision in both?

The two public rows `635cca5833fd4e67` and `58a81f994f503dd2` have opposite laboratory answers. Their [baseline projections](../unified_threat_detection_v1/evidence/queries.jsonl) have the same bytes. Let $B(w)$ denote a projected observation and $Q(w)$ the answer. For any deterministic classifier $f$,

$$
B(w_1)=B(w_2)\ \Longrightarrow\ f(B(w_1))=f(B(w_2)).
$$

If $Q(w_1)\ne Q(w_2)$, a definite answer based only on $B$ must be wrong on at least one of the two. Changing the threshold cannot separate equal inputs. An unknown result is appropriate until the observer receives another distinguishing fact. This argument concerns the selected projection and query. A separate sensor or trusted grant record could change the result.

## Methods

The studies share the post-refinement revision `68b4324a9787d6a86e5c2236fe0a1b555c6af09a` and [separate](../hearthproof_v1/DEFENSE_METRICS_SPEC.md) [registrations](../unified_threat_detection_v1/DEFENSE_METRICS_SPEC.md). Independent worktrees separated the proof challenge and review, solution and verifier, numerical replication, and public transfer study. Their commits remain in the [integration history](../hearthproof_v1/FINAL_REPORT.md#integration-history). The roles shared one host account. This is procedural independence.

### Verification

Write $R(s)$ for response, $C_s(o)$ for currency and $S_s(o)$ for support. The [first theorem](../../HearthAV/proofs/solutions/H1/Main.lean) assumes

$$
\forall s,\quad R(s)\implies\exists o:\mathrm{Observation}(s),\ C_s(o)\land S_s(o).
$$

It proves $\neg R(s)$ when no current observation in that state supports the response. The second theorem preserves a witness when the earlier observation predicate implies the later predicate and support stays fixed. Each theorem is polymorphic over the state type and the state-dependent type of observations. Neither verifies a sensor implementation.

The reviewer fixed the statements, universes, approved axioms and challenge cases. The candidate contributed proof terms. The [verifier](../../HearthAV/tools/hearthproof.py) checked the source tree, isolated syntax parsing, sandboxed statement comparison, permitted axioms and six kernel reports using [Lean 4.37.0](https://github.com/leanprover/lean4/releases/tag/v4.37.0). A standalone replay checked a new export from that build. For eleven complete exports we repeated the kernel import in two fresh KVM guests. The [sandboxed Lake comparator](https://lean-lang.org/doc/reference/latest/Build-Tools-and-Distribution/Lake/) ran on the host. The guest did not provide its required nested namespaces.

### Observation transfer

The synthetic query was $Q=C\land P\land L\land\neg A$, where $C$ now denotes completion of the selected change, $P$ protection of the specified version, $L$ verified linkage to the subject generation and $A$ authority. A positive conclusion requires evidence for all four terms. A known false conjunct suffices for a negative. Unobserved authority does not establish its absence.

The [field matrix](../unified_threat_detection_v1/evidence/fields.csv) describes eight planes and 336 field or witness entries. The engines received only representable observations. The external scorer retained the laboratory facts separately. Each replay used inert fixtures. No recommendation was enacted. Two host processes and two fresh VM boots, each with direct and Phase-2 processes, produced six comparable runs.

## Results

| Measurement | Observed | Interpretation |
| --- | --- | --- |
| Registered P-A | 32/32 invalid rejected, 10/10 valid accepted | 7 tree or contract checks, 19 syntax checks, 6 statement mismatches |
| Further review | 16/16 invalid rejected and 16/16 valid accepted, plus the reference | 75 final submissions including P-A. No infrastructure failures in this cohort |
| Report integrity | 65/65 output omissions and 12/12 fresh altered twins inconclusive | The original verifier retained 60 definite outcomes among 65 incomplete reports |
| Export integrity | 12/12 incomplete copies failed the combined test | Six syntactically valid prefixes returned raw kernel success counts of 8 to 455 |
| Public transfer | Laboratory answers 1 positive, 7 negative, 4 unknown. Baseline 12 unknown | Five decisions lost completion evidence first and three lost authority evidence first |
| Direct agreement | 264/264 public and 41/41 diagnostic prefixes | Equal engine inputs can agree while actual transport fails |
| Serializer capture | 0/30 Python frames parsed. All eight native plane controls parsed | Reproduces the open [A3-DIV-001](../../HearthAV/contracts/ipc_protocols.json) divergence on captured bytes |
| Resource bounds | S0 p99 168.91 ms before, 165.19 ms after. No privileged growth | A matched resource budget. The small timing difference is descriptive |

The [review record](../hearthproof_v1/redteam/review/README.md) preserves the first revision and both corrections. For the 32 public negatives the two-sided exact 95% lower endpoint under an independent Bernoulli model is $0.025^{1/32}=0.8911$. These cases are intentionally constructed and related. The number describes the registered calculation. It supplies no population guarantee. Repeated boots, alternate implementations and repeated scorer runs contribute no additional independent cases.

### A second limit on confidence

In [H5a](../hearthproof_v1/replication/README.md) each of eight independent variables is equally likely to be zero or two. Each has mean one. Flooring at one changes each mean to $3/2$. The mixture assigns 0.02 to the constant, 0.04 in total to the singletons, 0.24 to six pair terms and 0.70 to the product. With independence its mean becomes

$$
0.02 + 0.04(3/2) + 0.24(3/2)^2 + 0.70(3/2)^8
= 237571/12800.
$$

At least five twos suffice to cross 20. With four or fewer the full expression stays below 20. The count is therefore $\sum_{k=5}^8 \binom{8}{k}=93$ of 256. Removing the floor gives mean one and a single crossing. Sharing a single raw variable among all planes gives one crossing out of two. Selecting the maximum of two independent variables gives mean $3/2$. Each experiment isolates a different assumption.

The [exact oracle](../hearthproof_v1/replication/oracle.py), Python helper and Rust probe agreed on every threshold decision. The maximum absolute error versus exact arithmetic was $9.44\times10^{-14}$. These are scores on a fully enumerated law. They do not estimate an endpoint false-positive rate. No result at 20 validates the proposed H5b threshold of 100.

## Decision and limitations

Proceed with the H8 observation contract and H9 capability model alongside an independently scoped H2 policy study. Preserve the two worlds above as a permanent regression pair. Any new carrier of completion or authority should identify its source, object version, time and coverage before receiving evidentiary weight. Evaluate the IPC repair separately. Keep H5b and H5c conditional on independently justified assumptions.

H1 gives a tool for checking future statements. The study does not prove that production code implements the statements, that the full detector is calibrated, or that any field detection rate improved. No change was made to the scanner, response logic, installed configuration, privileged code or shipping closure. [Broader repository checks](../hearthproof_v1/VALIDATION.md) are recorded separately. The global 72-metric audit remains inconclusive.
