# Literature Review — `Unified Threat Detection v1`

**A mathematical basis for observation, attribution, identifiability and response in HearthAV**

- **Program** — Pre-session scientific feasibility proposal (`research/proposals/unified_threat_detection_v1/`)
- **Date** — 30 December 2026 UTC
- **Baseline revision** — `cd18a198dbd7725ff789fb1fd2c4a8d9205a61b6`
- **Scope** — 26 selected papers, technical reports, standards and verification records. This is a targeted review for H8–H14.
- **Companions** — [Report](SCIENTIFIC_REPORT_AND_PROPOSALS.md) · [Protocol](STUDY_PROTOCOL.md) · [Register](hypotheses.json) · [HearthProof review](../hearthproof_v1/LITERATURE_REVIEW.md)

---

## 1. What would make a detection theory unified?

A unifying theory needs one definition of what an observer can distinguish. It must explain how an artifact's potential behavior constrains possible executions, how evidence about an execution survives aggregation, and how the remaining uncertainty affects a decision. An accurate anomaly detector can contribute an observation without resolving any of these questions on its own.

The review selected sources for a specific contribution to a proof obligation or a comparison design. It includes systems papers as empirical precedents, mathematical sources for definitions and bounds, and engineering accounts for verification practice. Each hypothesis below has an additional HearthAV-specific assumption that requires independent testing. The numerical gates in the [protocol](STUDY_PROTOCOL.md) are proposed experimental choices.

## 2. Typed histories and security telemetry

1. **Entities, activities and responsibility.** The [W3C provenance model](https://www.w3.org/TR/prov-dm/) [1] distinguishes an entity from an activity and the agent responsible for it. H8 needs a further distinction between an underlying activity and reports about it. A kernel report and a copied alert can describe one activity. A new object version can also make two identical path labels refer to different entities.
2. **Time and causality.** [Lamport's event order](https://lamport.azurewebsites.net/pubs/time-clocks.pdf) [2] motivates preserving partial order. Timestamp order alone can place unrelated observations in a sequence. Require explicit handoff witnesses, preserve incomparability and test across the actual [bridge timing windows](../../../HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs#L83).
3. **Graph-based detection.** [UNICORN](https://www.ndss-symposium.org/ndss-paper/unicorn-runtime-provenance-based-detector-for-advanced-persistent-threats/) [3] and [Kairos](https://par.nsf.gov/biblio/10578703) [4] use provenance to detect or investigate suspicious activity. These systems motivate measuring the cost of retaining history and the quality of an explanation. Our first question is narrower. Which facts about a particular change survive the translation to a bounded graph? A high anomaly score cannot identify a missing authorization decision.

**Gap for H8.** The [Rust observation](../../../HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs#L174) and [Python observation](../../../HearthAV/src/monitoring/hearth_mesh_rules.py#L388) carry useful process, cause and cue fields. The study needs per-producer evidence that these fields establish the required identity, completion phase and coverage. An honest map of unavailable facts is a primary outcome.

## 3. From possible effects to equivalent executions

4. **Sound overapproximation.** [Cousot and Cousot](https://www.di.ens.fr/~cousot/COUSOTpapers/POPL77.shtml) [5] give a framework for relating concrete executions to abstract properties. In H9 a may-set contains all effects of every admitted execution. A branch that allows a write can also execute without writing. Detection needs a separate observation of which path occurred.
5. **Refinement.** [Abadi and Lamport](https://lamport.azurewebsites.net/pubs/abadi-existence.pdf) [6] study maps connecting different descriptions of a system. H9 must map concrete events to the same operation types used in the static summary. H12 must explain what a bounded state represents when information disappears. Those maps can fail independently.
6. **Independent actions.** [Trace theory](https://www2.informatik.uni-stuttgart.de/fmi/ti/veroeffentlichungen/pdffiles/DiekertMuscholl2011.pdf) [7] identifies executions related by exchanges of independent actions. A shared counter, a grant boundary or a cue can make a swap observable. H10 restricts exchanges to independently certified, disjoint activities within a closed bin.
7. **Testing relations between executions.** The [metamorphic testing survey](https://doi.org/10.1109/TSE.2016.2532875) [8] motivates checking transformations with known effects on outputs. A detector that always returns unknown is invariant under every renaming. The study therefore includes changes to an authority binding and a witnessed dependency that an equivalence checker must recognize.

**Gap for H9 and H10.** The finite grammar makes exact may-sets computable and allows independent enumeration. Transfer to [HearthProbe's analyzer](../../../HearthAV/src/scanning/hearthprobe_acg.py#L1415) requires a documented common semantics. A producer outside that semantics remains unevaluated.

## 4. What counts as another piece of evidence?

8. **Provenance algebra.** [Green, Karvounarakis and Tannen](https://doi.org/10.1145/1265530.1265535) [9] give an algebraic account of how input annotations propagate through queries. The choice of algebra matters. H11 uses set union to count unique measurement origins because union is idempotent. The study retains the derivation graph alongside the set, since a set alone cannot distinguish two alternative justifications from a requirement for both.
9. **Explaining a result.** [Meliou and colleagues](https://people.cs.umass.edu/~ameli/projects/causality/papers/MUD2010.pdf) [10] relate causes of query answers to changes in inputs and computations. H11 uses a limited intervention, deleting an origin and recomputing descendants. If another sufficient origin survives, the conclusion may persist. This test addresses sensitivity of the recorded explanation. Claims about real-world causal intent require additional evidence.

**Gap for H11.** A nonzero cause key, a cue reference and a claimed fresh measurement serve different purposes. The [ingestion path](../../../HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs#L1505) and [checkpoint path](../../../HearthAV/core/crates/hearth-fusion/src/mesh/checkpoint.rs) motivate explicit tests for replay and eviction. Two separately attested measurements can still share a statistical source.

## 5. Diagnosis from partial observations

10. **Diagnosability.** [Sampath and colleagues](https://web.eecs.umich.edu/~teneket/pubs/DiagnosabilityOfDES-1995.pdf) [11] study when failures can be diagnosed from event observations. H13 asks a finite-prefix question. Can two admissible histories explain the same records while disagreeing on the protected-change predicate? If so, any definite answer fails for one of them. Eventual diagnosis after more observations is a separate question.
11. **Decentralized information.** [Debouk, Lafortune and Teneketzis](https://web.eecs.umich.edu/~teneket/pubs/CoordinatedDecentralizedDiagnosis-2000.pdf) [12] examine how local observers and a coordinator can support diagnosis. H12 likewise requires explicit local reporting assumptions. A local report about one generation cannot safely be joined with a grant belonging to another.
12. **State-machine comparison.** [Lynch and Vaandrager](https://www.sciencedirect.com/science/article/pii/S0890540185711340) [13] develop simulation relations for systems. H12 proposes to relate each bounded state to a set of full histories. Testing the inclusion after every transition catches a transient unsupported conclusion even if the final state later agrees.
13. **Inconclusive prefixes.** [Bauer, Leucker and Schallhart](https://christian.schallhart.net/publications/2011--tosem--runtime-verification-for-ltl-and-tltl.pdf) [14] develop finite-prefix monitoring semantics with inconclusive outcomes. H13 separates uncertainty among admissible explanations from an input with no admissible explanation. The latter needs a diagnostic for a bad observation or an incomplete model.
14. **Losing information.** [Blackwell](https://doi.org/10.1214/aoms/1177729032) [15] compares statistical experiments by the decisions their observations support. H13 needs only the elementary case of deterministic erasure. Hiding a coordinate merges classes, so the compatible set can only grow. A new definite positive after simple erasure would require investigation.

**Gap for H12 and H13.** No cited result establishes the truthfulness or completeness of HearthAV telemetry. The proposal makes a falsifiable claim about an enumerated population. It also asks how often the baseline interfaces can express the same query. A low baseline coverage result is scientifically informative.

## 6. Decision theory and statistical evidence

15. **Identification and action.** [Manski](https://arxiv.org/abs/2204.11318) [16] connects limits on what can be identified with decisions under incomplete information. H14 preserves the compatible labels when making a decision. A recommendation to review an event gives the operator a next step while the truth remains unresolved.
16. **Rejecting an uncertain classification.** [Chow](https://research.ibm.com/publications/on-optimum-recognition-error-and-reject-tradeoff) [17] and [SelectiveNet](https://proceedings.mlr.press/v97/geifman19a) [18] motivate reporting performance alongside the fraction of cases receiving a decision. H13 requires an explicit witness of ambiguity. H14 can recommend review even with a known positive if the conditions for a stronger response fail.
17. **Robust choice.** [Gilboa and Schmeidler](https://www.sciencedirect.com/science/article/pii/0304406889900189/pdf) [19] provide a foundation for decisions under multiple priors. The proposed finite rule minimizes the worst expected loss over all distributions on the compatible labels. Protected subjects and disabled modes restrict the allowed actions first. The conclusion is conditional on the selected costs and the scope of the uncertainty set.
18. **Anytime validity.** [Vovk and Wang](https://arxiv.org/abs/1912.06116) [20] address e-value combination. [Ramdas and colleagues](https://arxiv.org/abs/2210.01948) [21] discuss inference valid under optional stopping. [Choe and Ramdas](https://arxiv.org/abs/2402.09698) [22] address the information available when combining evidence. [Revised H5](../hearthproof_v1/SCIENTIFIC_REPORT_AND_PROPOSALS.md#h5-revision-and-proof-obligations) specifies one joint history, predictable weights and conditional bounds. H14 consumes a scoped crossing certificate only. An e-value supplies neither a posterior threat probability nor a loss table.

**Gap for H14.** A system can optimize a specified table perfectly and still choose a poor policy for people. Varying the cost of a hold exposes ties and reversals. Real user preferences, disruption costs and conditional calibration remain independent empirical questions.

## 7. Verification and experimental validity

19. **Executable specifications.** The [Cedar development account](https://www.amazon.science/publications/how-we-built-cedar-a-verification-guided-approach) [23] connects formal modeling to implementation testing. [The MIT-hosted GLn verification record](https://math.mit.edu/~drew/gln/) [24] illustrates independent checks against a fixed challenge. The transferable practice is to freeze the statement, record exactly what was checked and retain unresolved checks. The mathematical results about GLn establish no security claim for HearthAV.
20. **Evaluation bias.** [TESSERACT](https://www.usenix.org/conference/usenixsecurity19/presentation/pendlebury) [25] studies the effects of temporal and distributional bias in malware evaluation. [Arp and colleagues](https://www.usenix.org/conference/usenixsecurity22/presentation/arp) [26] survey evaluation pitfalls in security machine learning. These motivate family-level splits, visible-input leakage tests and the distinction between a finite truth table and a field sample. The public enumeration cannot simultaneously serve as an unseen benchmark.

## 8. Synthesis and open obligations

| Card | Borrowed method | What would refute the proposed use in HearthAV |
|---|---|---|
| H8 | Typed provenance and event order [1–4] | Two process generations merge, or a record acquires an unwitnessed predecessor. |
| H9 | Abstract interpretation and refinement [5–6] | One admitted execution escapes its summary or an unchosen operation becomes an observed fact. |
| H10 | Trace equivalence and metamorphic tests [7–8] | An allowed swap changes a protected output, or a changed grant passes the equivalence check. |
| H11 | Provenance and deletion [9–10] | Replay adds a root, or removal of a necessary origin leaves an unsupported conclusion. |
| H12 | Decentralized diagnosis and simulation [11–13] | One closed prefix excludes the actual history or a recovery fault enables a stronger response. |
| H13 | Prefix semantics and identifiability [11, 14–16] | A mixed class gets a definite label or a single-label class is left undecided by the exact oracle. |
| H14 | Selective decisions and worst-case loss [16–22] | A forbidden action is recommended or an allowed action has strictly smaller worst-case loss. |

The [study protocol](STUDY_PROTOCOL.md) turns these obligations into separate comparisons. References [23–26] inform how to judge evidence for all seven cards. A result limited to the synthetic view must retain that qualifier in any later report.

---

## References

1. Moreau, L., and Missier, P., eds. (2013). [PROV-DM: The PROV Data Model](https://www.w3.org/TR/prov-dm/). W3C Recommendation.
2. Lamport, L. (1978). [Time, Clocks, and the Ordering of Events in a Distributed System](https://lamport.azurewebsites.net/pubs/time-clocks.pdf). Communications of the ACM.
3. Han, X., et al. (2020). [UNICORN: Runtime Provenance-Based Detector for Advanced Persistent Threats](https://www.ndss-symposium.org/ndss-paper/unicorn-runtime-provenance-based-detector-for-advanced-persistent-threats/). NDSS.
4. Cheng, Z., et al. (2024). [Kairos: Practical Intrusion Detection and Investigation using Whole-system Provenance](https://par.nsf.gov/biblio/10578703). IEEE Symposium on Security and Privacy.
5. Cousot, P., and Cousot, R. (1977). [Abstract interpretation: A unified lattice model for static analysis of programs by construction or approximation of fixpoints](https://www.di.ens.fr/~cousot/COUSOTpapers/POPL77.shtml). POPL.
6. Abadi, M., and Lamport, L. (1988). [The Existence of Refinement Mappings](https://lamport.azurewebsites.net/pubs/abadi-existence.pdf). DEC Systems Research Center report 29.
7. Diekert, V., and Muscholl, A. (2011). [Trace Theory](https://www2.informatik.uni-stuttgart.de/fmi/ti/veroeffentlichungen/pdffiles/DiekertMuscholl2011.pdf). Author manuscript.
8. Segura, S., Fraser, G., Sánchez, A. B., and Ruiz-Cortés, A. (2016). [A Survey on Metamorphic Testing](https://doi.org/10.1109/TSE.2016.2532875). IEEE Transactions on Software Engineering.
9. Green, T. J., Karvounarakis, G., and Tannen, V. (2007). [Provenance Semirings](https://doi.org/10.1145/1265530.1265535). PODS.
10. Meliou, A., Gatterbauer, W., Moore, K. F., and Suciu, D. (2010). [Why So? or Why No? Functional Causality for Explaining Query Answers](https://people.cs.umass.edu/~ameli/projects/causality/papers/MUD2010.pdf). MUD.
11. Sampath, M., et al. (1995). [Diagnosability of Discrete-Event Systems](https://web.eecs.umich.edu/~teneket/pubs/DiagnosabilityOfDES-1995.pdf). IEEE Transactions on Automatic Control.
12. Debouk, R., Lafortune, S., and Teneketzis, D. (2000). [Coordinated Decentralized Protocols for Failure Diagnosis of Discrete Event Systems](https://web.eecs.umich.edu/~teneket/pubs/CoordinatedDecentralizedDiagnosis-2000.pdf). Discrete Event Dynamic Systems.
13. Lynch, N., and Vaandrager, F. (1995). [Forward and Backward Simulations. I. Untimed Systems](https://www.sciencedirect.com/science/article/pii/S0890540185711340). Information and Computation.
14. Bauer, A., Leucker, M., and Schallhart, C. (2011). [Runtime Verification for LTL and TLTL](https://christian.schallhart.net/publications/2011--tosem--runtime-verification-for-ltl-and-tltl.pdf). ACM Transactions on Software Engineering and Methodology.
15. Blackwell, D. (1953). [Equivalent Comparisons of Experiments](https://doi.org/10.1214/aoms/1177729032). Annals of Mathematical Statistics.
16. Manski, C. F. (2022, revised 2024). [Identification and Statistical Decision Theory](https://arxiv.org/abs/2204.11318). Preprint.
17. Chow, C. K. (1970). [On Optimum Recognition Error and Reject Tradeoff](https://research.ibm.com/publications/on-optimum-recognition-error-and-reject-tradeoff). IEEE Transactions on Information Theory.
18. Geifman, Y., and El-Yaniv, R. (2019). [SelectiveNet: A Deep Neural Network with an Integrated Reject Option](https://proceedings.mlr.press/v97/geifman19a). ICML.
19. Gilboa, I., and Schmeidler, D. (1989). [Maxmin Expected Utility with Non-Unique Prior](https://www.sciencedirect.com/science/article/pii/0304406889900189/pdf). Journal of Mathematical Economics.
20. Vovk, V., and Wang, R. (2021). [E-values: Calibration, Combination, and Applications](https://arxiv.org/abs/1912.06116). Annals of Statistics.
21. Ramdas, A., Grünwald, P., Vovk, V., and Shafer, G. (2023). [Game-Theoretic Statistics and Safe Anytime-Valid Inference](https://arxiv.org/abs/2210.01948). Statistical Science.
22. Choe, Y. J., and Ramdas, A. (2024, revised 2026). [Combining Evidence Across Filtrations](https://arxiv.org/abs/2402.09698). Preprint.
23. Disselkoen, C., et al. (2024). [How We Built Cedar: A Verification-Guided Approach](https://www.amazon.science/publications/how-we-built-cedar-a-verification-guided-approach). Amazon Science.
24. Sutherland, A. V. (2026). [Verification files for Lean proofs of Langlands reciprocity for GLn and related results](https://math.mit.edu/~drew/gln/). MIT-hosted verification record, accessed 30 December 2026.
25. Pendlebury, F., et al. (2019). [TESSERACT: Eliminating Experimental Bias in Malware Classification across Space and Time](https://www.usenix.org/conference/usenixsecurity19/presentation/pendlebury). USENIX Security.
26. Arp, D., et al. (2022). [Dos and Don'ts of Machine Learning in Computer Security](https://www.usenix.org/conference/usenixsecurity22/presentation/arp). USENIX Security.
