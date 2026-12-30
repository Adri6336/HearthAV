# Literature Review: `HearthProof v1`

**Asymmetric Formal Verification, Proof-Carrying Specifications, and Zero-TCB-Growth Mathematical Assurance for AI-Era Endpoint Defenses**

- **Program:** Pre-Session Scientific Feasibility Proposal (`research/proposals/hearthproof_v1/`)
- **Date:** December 29, 2026
- **Baseline Revision:** `417518960b8bf2a3ec31dbdc8ebb2a855db59bb5` (post-`HearthAudit v1` / `HearthFleet v1` proposal)
- **Scope:** 38 references spanning independent proof checking, Rust/C/eBPF verification, verified parsers, numerical analysis, sequential evidence and epistemic auditing.
- **H5 revision, 30 December 2026 UTC** — [Report](SCIENTIFIC_REPORT_AND_PROPOSALS.md#h5-revision-and-proof-obligations) · [Replication protocol](STUDY_PROTOCOL.md#7-revised-h5-study) · [Register](hypotheses.json)

---

## 1. Epistemic Limits of Testing Alone Against Adversarial AI

HearthAV's existing R&D methodology (`SCIENTIFIC_METHODOLOGY_AND_TOOLKIT_GUIDE.md`, Laws 1–7) and `HearthAudit v1` (ADR-0004) represent an unusually rigorous empirical standard: SHA-256-disjoint red-team corpora, Law 5 generalization rounds, KVM isolation, and anytime-valid sequential statistics. Yet statistical metrology itself proves why empirical testing cannot be the final layer of defense against a reasoning-capable malicious AI:

1. **Finite-Sample & Unseen-Class Blind Spots (Good, 1953; Chao, 1984; Böhme & Falk, 2020):** Zero observed bypasses in $N$ tests only bounds failure probability on the *sampled distribution* via $p_U(0, N; \alpha) = 1 - \alpha^{1/N}$ ($N \ge 299$ for $1\%$ at $95\%$ confidence), while Good–Turing ($\hat{P}_{\text{unseen}} = f_1 / N$) and Chao1 ($\hat{S}_{\text{unseen}} \ge f_1^2 / (2f_2)$) quantify residual unseen vulnerability classes. An AI adversary that reads HearthAV's open-source code does not sample uniformly from a test corpus—it searches directly for the zero-measure corner case outside the corpus.
2. **Base-Rate Operational FPR Ceiling (Axelsson, 2000):** At realistic consumer Linux threat prevalence ($\pi \approx 10^{-5}$), maintaining user-tolerable precision requires $\text{FPR} < 10^{-5}$. Subtle numerical bugs (e.g., idle resting-bias drift or discretization pumping discovered in `HearthImmune ML v2` Law 5e–5f) destroy operational viability long before average benchmark accuracy moves.
3. **Minimal Trusted Computing Base & Asymmetric Verification (Saltzer & Schroeder, 1975; Necula, 1997):** Saltzer & Schroeder's principle of *economy of mechanism* warns that security assurance collapses when the TCB outgrows auditability. Necula's **Proof-Carrying Code (PCC)** paradigm establishes the fundamental asymmetry defenders need in an era of AI-synthesized code: *generating* a proof (or an exploit) may be arbitrarily hard, whereas *checking* a proof against a compact specification requires only a small, simple, auditable verifier kernel.

---

## 2. Interactive Theorem Proving, Anti-Cheat Comparators & Independent Kernels

4. **Lean 4 (de Moura & Ullrich, CADE 2021):** Lean 4 is simultaneously a dependently typed proof assistant and a high-performance functional programming language backed by a small, trusted C++ typechecking kernel based on dependent type theory with quotient types and classical choice (`[propext, Classical.choice, Quot.sound]`). Its dual role as both specification language and executable functional language enables *Verification-Guided Development* (see Cutler et al., 2024).
5. **Anti-Cheat Challenge/Solution Verification (`comparator` / `lake comparator`; Lean FRO, 2024–2026; `SafeVerify`, 2025):** When untrusted parties or AI agents synthesize proofs, naive compilation is insufficient because an adversarial or hallucinating agent can weaken theorem statements, shadow definitions, invoke `sorry`/`native_decide`, or inject custom axioms. The `comparator` architecture solves this by physically separating a trusted, read-only `challenge_module` (containing the specification with `sorry` placeholders) from an untrusted `solution_module`, verifying syntactic/definitional type identity for every listed theorem and restricting dependencies strictly to `permitted_axioms`.
6. **Independent Kernel Verification (`lean4lean`; Carneiro, 2024):** Even a small C++ typechecker can contain soundness bugs. `lean4lean` implements a complete, independent Lean 4 kernel written in Lean 4 itself (analogous to MetaCoq for Rocq/Coq; Sozeau et al., 2020), capable of re-checking Mathlib-scale `.olean` environments within $1.2\times$–$1.5\times$ of the C++ kernel while formally verifying its own metatheory.
7. **Large-Scale Formal Systems Precedents (Klein et al., SOSP 2009 / ACM TOCS 2014; Leroy, CACM 2009):** `seL4` proved end-to-end functional correctness, integrity, and non-interference of a ~10k-LOC microkernel down to binary code; `CompCert` proved semantic preservation for an optimizing C compiler. Both demonstrate that machine-checked invariants eliminate entire bug classes—memory corruption, undefined behavior, privilege leakage—that fuzzing never fully closes.

---

## 3. Verification-Guided Development for Security Policy Engines

8. **Cedar & Verification-Guided Development in Lean 4 (Cutler et al., OOPSLA 2024):** AWS's Cedar authorization engine is the closest production precedent for HearthAV's Phase 3 policy layer (`HearthAV/docs/PHASE_3.md`, `hearth-policy`, `decisions.py`). The Cedar team authored executable formal models of Cedar's evaluator and validator in **Lean 4** (~10× smaller than production Rust), proved type safety and validator soundness in Lean 4, and bridged the Lean model to the production Rust engine via automated **differential testing over millions of randomized inputs**. This directly matches HearthAV's three-regime architecture (ADR-0002): Lean 4 serves as the machine-checked canonical oracle while production Rust/Python/C code stays fast, lean, and zero-dependency.

---

## 4. Formal Verification for Safe Rust (`#![forbid(unsafe_code)]`)

HearthAV's Rust core crates (`HearthAV/core/crates/`) already enforce `#![forbid(unsafe_code)]` and strict panic-avoidance lints (`#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]` in `hearth-policy`). This places HearthAV's crates inside the exact sweet spot of modern Rust verification tools:

9. **Kani Rust Verifier (VanHattum et al., ICSE-SEIP 2022):** AWS's open-source bit-precise bounded model checker for Rust. Kani lowers Rust MIR directly to CBMC goto-programs, proving absence of panics, arithmetic overflows, out-of-bounds slices, and custom `kani::assert!` invariants exhaustively up to loop/unwinding bounds—ideal for fast CI verification of `hearth-policy`, `hearth-ledger`, and `hearth-fusion/src/mesh/efuse.rs`.
10. **Aeneas & Charon (Ho & Protzenko, ICFP 2022):** Charon extracts safe Rust MIR into LLBC (*Low-Level Borrow Calculus*), and Aeneas translates LLBC into **pure functional Lean 4 code**—leveraging Rust's borrow checker to eliminate heap/aliasing reasoning completely. This enables proving *unbounded* functional correctness of HearthAV's `#![forbid(unsafe_code)]` Rust crates directly inside the same Lean 4 + `comparator` ecosystem used for mathematical specifications.
11. **Verus (Lattuada et al., OOPSLA 2023; SOSP 2024):** An SMT-backed (Z3) deductive verifier for systems Rust using linear ghost types that erase completely at compile time (`+0` runtime overhead). Proven on OS page tables, crash-safe storage, and concurrent allocators—an ideal complement to Aeneas when verifying stateful systems crates (`hearth-contain`, `hearth-trust`, `hearth-tpm-attest`).
12. **Creusot (Denis, Jourdan & Marché, ICFP 2022):** Deductive Rust verification via prophecy-based translation to Why3, offering an alternative SMT/WhyML backend for pure Rust algorithmic code.

---

## 5. C11, eBPF LSM & Kernel Confinement Verification

HearthAV's kernel enforcement layer (`HearthAV/confinement/lsm/policy.h`, `gate.bpf.c`, `confinement/exec-gate/gate.c`, `native/immune/hi_core.c`) is written in bounded C11/eBPF—an area with mature, high-ROI formal tooling:

13. **CBMC (Clarke, Kroening & Lerda, TACAS 2004):** Bit-precise ANSI-C bounded model checking via SAT/SMT. Because `HearthAV/confinement/lsm/policy.h` (425 LOC) contains bounded loops (`HOME_SIZE`, `INTERPRETERS`, 256-byte leaf scan) and dual `#ifdef __bpf__` vs. `#else` compilation paths, CBMC can exhaustively prove **bit-for-bit functional equivalence** between the BPF branchless implementation and the host-tested implementation, plus absence of out-of-bounds reads, integer overflow, and path-prefix bypasses.
14. **Frama-C / WP (Kirchner et al., Formal Aspects of Computing 2015):** Deductive weakest-precondition verification for C11 annotated with ACSL contracts—suitable for unbounded safety properties on `native/immune/hi_core.c` (`hi_open_nosymlink`, `hi_copy_file_safe`, identity-stamp TOCTOU checks).
15. **JITTERBUG (Nelson et al., OSDI 2020) & Agni (Vishwanathan et al., CAV 2023):** Formal verification of Linux eBPF JIT compilers (JITTERBUG, uncovering 16 kernel JIT bugs) and the Linux eBPF verifier's range analysis (Agni, CAV 2023). These works highlight a crucial epistemic boundary for HearthAV: the Linux kernel's own eBPF verifier checks *memory safety and termination*, **not** *security policy correctness*—and even the verifier has had soundness bugs. Independently verifying `policy.h` semantics at the C/LLVM level closes the policy-logic gap that the kernel verifier cannot check.
16. **PREVAIL (Gershuni et al., PLDI 2019):** Abstract-interpretation verification of eBPF bytecode via the Zone domain, illustrating how static verification complements kernel checks without runtime overhead.

---

## 6. Verified Parsers (LangSec), Numerical ODEs & Sequential Statistics

17. **LangSec & Chameleon/Werewolf Differential Attacks (Jana & Shmatikov, IEEE S&P 2012; Sassaman et al., IEEE S&P Magazine 2013):** Parser differentials between an AV scanner and the OS/loader allow attackers to hide executable payloads inside valid-looking files. HearthAudit `AM-19` currently tests $N \ge 300$ differential pairs empirically.
18. **EverParse (Ramananandro et al., USENIX Security 2019):** Generates verified zero-copy C parsers from declarative format specifications with machine-checked proofs of memory safety, parse/serialize invertibility, and **non-malleability** (canonical unique representation). Applied to HearthAV's binary header/wire parsers (`contracts/bpf_abi.json`, `contracts/native_ffi.json`, ELF/ZIP/PDF pre-filters), non-malleability mathematically eliminates entire classes of parser-differential evasion.
19. **Rigorous Floating-Point Round-Off Verification — FPTaylor (Solovyev et al., ACM TOPLAS 2018) & Flocq (Boldo & Melquiond, IEEE ARITH 2011):** Proving a continuous-time ODE theorem over $\mathbb{R}$ (such as `HearthImmune ML v2` Theorem 2′ Bateman monotonicity or Theorem 3 zero-anchored Lyapunov stability) does *not* automatically imply the IEEE-754 `f64` implementation preserves strict monotonicity under cancellation or subnormal underflow. FPTaylor (symbolic Taylor expansions) and Flocq (formal IEEE-754 library) bridge the real-to-float gap with machine-checkable error bounds.
20. **Monotonicity and statistical validity.** Monotone networks [36] motivate order-preservation tests for HearthImmune. Sequential evidence requires a different property. The expected value under every stated null law must satisfy the relevant bound. Increasing a ranking score with more observations alone gives no such guarantee [28, 35].
21. **Tamper-Evident Merkle Logs (Crosby & Wallach, USENIX Security 2009; RFC 6962, Laurie et al., 2013):** `HearthAudit v1` (`audit_lab/ledger.py`) and `hearth-ledger` rely on domain-separated Merkle trees (`0x00` leaf / `0x01` internal) and odd-node handling to prevent second-preimage attacks (CVE-2012-2459). Structural Merkle binding and append-only consistency are compact, high-value deductive proof targets.

---

### Implications for H5a–H5c

- **H5a.** [Vovk and Wang](https://arxiv.org/abs/1912.06116) explain how to merge e-values with arbitrary dependence. Flooring at one can increase expectation, and products of dependent inputs can fail even without the floor. The [finite example](STUDY_PROTOCOL.md#h5a-exact-negative-controls) isolates these failures and also tests taking a maximum.
- **H5b.** [Sequential merging](https://arxiv.org/abs/2007.06382) requires explicit information and timing assumptions. [Choe and Ramdas](https://arxiv.org/abs/2402.09698) explain the difficulty of moving a guarantee between filtrations. A cue or a sensor choice can depend on another plane's past. Require conditional bounds given that joint past before applying the [anytime-valid argument](https://arxiv.org/abs/2210.01948). A shared cause and statistical dependence are different questions. [H11](../unified_threat_detection_v1/SCIENTIFIC_REPORT_AND_PROPOSALS.md#h11-attribution-and-conservation-of-evidence) handles attribution.
- **H5c.** A theorem about exact updates leaves rounding and recovery open. Compare both endpoints of a conservative interval to the exact reference [32]. Measure abstentions as well as decisions. Preserve the legacy OP-eFuse score separately for comparison.

## 7. Governance, Selective Verification & AI-Assisted Proof Engineering

22. **Selective Regression & Verification Routing (Rothermel & Harrold, 1997; Gligoric et al., ISSTA 2015; Machalica et al., ICSE-SEIP 2019):** Running full formal verification on every commit stalls engineering velocity. Coupling proof obligations to HearthScale's existing CIRS router (`HearthAV/tools/arch/cirs_router.py`)—with content-addressed `.olean`/CBMC/Kani caches and fail-closed Tier 3 escalation—preserves fast iteration while enforcing zero-escape verification on TCB and math boundaries.
23. **Empirical Complexity Growth Under AI Velocity (He et al., 2025, `arXiv:2511.04427`; Brooks, 1987):** AI coding velocity creates persistent accidental complexity unless governed by automated ratchets. Formal verification carries its own maintenance tax (*proof debt*): proofs must therefore target **small, stable, high-leverage invariants** (Phase 3 pure policy, `policy.h`, mathematical cores, ABI contracts) rather than churning UI or orchestration code.

---

## 8. Synthesis: Mapping Literature to HearthAV Subsystems

| Literature Pillar | Primary Tool / Method | HearthAV Target Subsystem | Exact Gap Closed |
|---|---|---|---|
| Anti-Cheat Proof Separation | Lean 4 `lake comparator` + `lean4lean` | `HearthAV/proofs/` (Stratum 3, `+0` TCB LOC) | Prevents AI/human proof smuggling (`sorry`, custom axioms, weakened specs) |
| Verification-Guided Policy (Cedar) | Lean 4 executable spec + differential fuzzing | `audit_policy/decisions.py`, `hearth-policy` | Proves Phase 3 fail-closed non-collapse & authorization invariants |
| Bit-Precise C/BPF Verification | CBMC dual-mode equivalence harness | `confinement/lsm/policy.h`, `exec-gate/gate.c` | Proves `#ifdef __bpf__` $\equiv$ host-tested path & zero OOB/prefix bypasses |
| Safe Rust Verification | Kani + deductive verification | `hearth-policy`, `hearth-ledger`, fusion prototypes | Check panic and numeric safety within declared bounds. Verify code refinement separately. |
| Sequential evidence | Exact enumeration, conditional proof, interval replay | H5a–H5c | Distinguish a counterexample to the ranking formula from a candidate bound and the accuracy of its implementations. |
| Real-to-Float ODE Verification | Lean 4 + Mathlib + FPTaylor/interval bounds | `src/immune/hearth_immune_ml.py` (`M10f★`) | Upgrades Theorems 1, 2′, 3 from empirical (`0/900`) to machine-checked |
| Non-Malleable Verified Parsers | EverParse / canonical parser specs | `contracts/*.json`, binary pre-filters (`AM-19`) | Closes parser-differential Chameleon/Werewolf classes beyond $N=300$ |
| Epistemic Honesty Guard | `V0`–`V3` Stratum + Axiom A8 lock | `tools/audit_lab/{schema,ledger,runner}.py` | Reduces `u` on code/math without faking wild/hardware/human proof |

---

## References

1. Angelopoulos, A. N., Bates, S., Fisch, A., Lei, L., & Schuster, T. (2024). *Conformal Risk Control.* ICLR 2024.
2. Axelsson, S. (2000). *The Base-Rate Fallacy and the Difficulty of Intrusion Detection.* ACM TISSEC, 3(3), 186–205.
3. Boldo, S., & Melquiond, G. (2011). *Flocq: A Unified Library for Proving Floating-Point Algorithms in Coq.* IEEE ARITH 2011, pp. 243–252.
4. Böhme, M., & Falk, B. (2020). *Fuzzing: On the Exponential Cost of Vulnerability Discovery.* ACM ESEC/FSE 2020, pp. 713–724.
5. Brooks, F. P. (1987). *No Silver Bullet—Essence and Accidents of Software Engineering.* IEEE Computer, 20(4), 10–19.
6. Carneiro, M. (2024). *Lean4Lean: Verifying a Typechecker for Lean, in Lean.* arXiv:2403.14064.
7. Chao, A. (1984). *Nonparametric Estimation of the Number of Classes in a Population.* Scandinavian Journal of Statistics, 11(4), 265–270.
8. Clarke, E., Kroening, D., & Lerda, F. (2004). *A Tool for Checking ANSI-C Programs (CBMC).* TACAS 2004, LNCS 2988, pp. 168–176.
9. Crosby, S. A., & Wallach, D. S. (2009). *Efficient Data Structures for Tamper-Evident Logging.* USENIX Security 2009, pp. 317–334.
10. Cutler, J. W., Disselkoen, C., Eline, A., He, S., Headley, K., Hicks, M., Hietala, K., Ioannidis, E., Kastner, J., Mamat, A., McAdams, D., McCutchen, M., Rungta, N., Torlak, E., & Wells, A. (2024). *Cedar: A New Language for Expressive, Fast, Safe, and Analyzable Authorization.* Proc. ACM Program. Lang. (OOPSLA 2024).
11. de Moura, L., & Ullrich, S. (2021). *The Lean 4 Theorem Prover and Programming Language.* CADE-28, LNCS 12699, pp. 625–635.
12. Denis, X., Jourdan, J.-H., & Marché, C. (2022). *Creusot: A Foundry for the Deductive Verification of Rust Programs.* ICFEM 2022, LNCS 13478.
13. Gershuni, E., Amit, N., Gurfinkel, A., Narodytska, N., Navas, J. A., Rinetzky, N., Ryzhyk, L., & Sagiv, M. (2019). *Simple and Precise Static Analysis of Untrusted Linux Kernel Extensions (PREVAIL).* ACM PLDI 2019, pp. 1069–1084.
14. Gligoric, M., Eloussi, L., & Marinov, D. (2015). *Practical Regression Test Selection with Dynamic File Dependencies.* ACM ISSTA 2015, pp. 211–222.
15. Good, I. J. (1953). *The Population Frequencies of Species and the Estimation of Population Parameters.* Biometrika, 40(3–4), 237–264.
16. He, H., et al. (2025). *Speed at the Cost of Quality: How Cursor AI Increases Short-Term Velocity and Long-Term Complexity in Open-Source Projects.* arXiv:2511.04427.
17. Ho, S., & Protzenko, J. (2022). *Aeneas: Rust Verification by Functional Translation.* Proc. ACM Program. Lang. (ICFP 2022), 6, Article 116.
18. Jana, S., & Shmatikov, V. (2012). *Abusing File Processing in Malware Detectors for Fun and Profit.* IEEE S&P 2012, pp. 80–94.
19. Kirchner, F., Kosmatov, N., Prevosto, V., Signoles, J., & Yakobowski, B. (2015). *Frama-C: A Software Analysis Perspective.* Formal Aspects of Computing, 27(3), 573–609.
20. Klein, G., Elphinstone, K., Heiser, G., Andronick, J., Cock, D., Derrin, P., Elkaduwe, D., Engelhardt, K., Kolanski, R., Norrish, M., Sewell, T., Tuch, H., & Winwood, S. (2009/2014). *seL4: Formal Verification of an OS Kernel.* SOSP 2009 / ACM TOCS 32(1).
21. Lattuada, A., Hance, T., Cho, C., Brun, M., Subasinghe, I., Zhou, Y., Howell, J., Parno, B., & Hawblitzel, C. (2023). *Verus: Verifying Rust Programs using Linear Ghost Types.* Proc. ACM Program. Lang. (OOPSLA 2023).
22. Lattuada, A., Hance, T., Bosamiya, J., Brun, M., Cho, C., LeBlanc, H., Srinivasan, P., Achermann, R., Chajed, T., Hawblitzel, C., Howell, J., Lorch, J. R., Padon, O., & Parno, B. (2024). *Verus: A Practical Foundation for Systems Verification.* ACM SOSP 2024.
23. Laurie, B., Langley, A., & Kasper, E. (2013). *Certificate Transparency.* IETF RFC 6962.
24. Leroy, X. (2009). *Formal Verification of a Realistic Compiler (CompCert).* Communications of the ACM, 52(7), 107–115.
25. Machalica, M., Samylkin, A., Porth, M., & Chandra, S. (2019). *Predictive Test Selection.* ICSE-SEIP 2019, pp. 91–100.
26. Necula, G. C. (1997). *Proof-Carrying Code.* ACM POPL 1997, pp. 106–119.
27. Nelson, L., Van Geffen, J., Torlak, E., & Wang, X. (2020). *Specification and Verification in the Field: Applying Formal Methods to BPF Just-in-Time Compilers in the Linux Kernel (JITTERBUG).* USENIX OSDI 2020.
28. Ramdas, A., Grünwald, P., Vovk, V., & Shafer, G. (2023). *Game-Theoretic Statistics and Safe Anytime-Valid Inference.* Statistical Science, 38(4), 576–601.
29. Ramananandro, T., Delignat-Lavaud, A., Fournet, C., Swamy, N., Chajed, T., Kobeissi, N., & Protzenko, J. (2019). *EverParse: Verified Secure Zero-Copy Parsers for Authenticated Message Formats.* USENIX Security 2019, pp. 1465–1482.
30. Saltzer, J. H., & Schroeder, M. D. (1975). *The Protection of Information in Computer Systems.* Proceedings of the IEEE, 63(9), 1278–1308.
31. Sassaman, L., Patterson, M. L., Bratus, S., & Locasto, M. E. (2013). *Security Applications of Formal Language Theory (LangSec).* IEEE Systems Journal, 7(3), 489–500.
32. Solovyev, A., Baranowski, M. S., Briggs, I., Jacobsen, C., Rakamarić, Z., & Gopalakrishnan, G. (2018). *Rigorous Estimation of Floating-Point Round-Off Errors with Symbolic Taylor Expansions (FPTaylor).* ACM TOPLAS, 40(4), Article 16.
33. VanHattum, A., Schwartz-Narbonne, D., Chong, N., & Sampson, A. (2022). *Verifying Dynamic Trait Objects in Rust (Kani).* ICSE-SEIP 2022, pp. 321–330.
34. Vishwanathan, H., Shachnai, M., Narayana, S., & Nagarakatte, S. (2023). *Verifying the Verifier: eBPF Range Analysis Verification (Agni).* CAV 2023, LNCS 13966, pp. 226–251.
35. Vovk, V., & Wang, R. (2021). *E-values: Calibration, Combination and Applications.* Annals of Statistics, 49(3), 1736–1754.
36. You, S., Ding, D., Canini, K., Pfeifer, J., & Gupta, M. (2017). *Deep Lattice Networks and Partial Monotonic Functions.* NeurIPS 2017, 30.
37. Vovk, V., & Wang, R. (2020, revised 2024). [Merging sequential e-values via martingales](https://arxiv.org/abs/2007.06382).
38. Choe, Y. J., & Ramdas, A. (2024, revised 2026). [Combining Evidence Across Filtrations](https://arxiv.org/abs/2402.09698).
