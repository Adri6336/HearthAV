# Literature Review: Scientific Security Auditing, Statistical Inference & Autonomous AI Defense

**Program:** `research/auditing-methods/`  
**Date:** December 28, 2026  
**Scope:** Verified peer-reviewed foundations spanning nine thematic pillars (67 references) supporting the 72-metric auditing framework ([`CORE_METRICS_CATALOG.md`](CORE_METRICS_CATALOG.md)) and its epistemology ([`SCIENTIFIC_FOUNDATIONS_AND_EPISTEMOLOGY.md`](SCIENTIFIC_FOUNDATIONS_AND_EPISTEMOLOGY.md)). Every citation below corresponds to an established, verifiable published work or standard; no unverified or fabricated entries are included.

---

## Pillar 1: Epistemology, Metrology & Foundations of Security Metrics

1. **Popper, K. R. (1959).** *The Logic of Scientific Discovery.* Hutchinson & Co. (Original German ed., *Logik der Forschung*, 1934).  
   — Establishes falsifiability as the demarcation criterion separating empirical science from dogma. Grounds **Axiom A3** (explicit $H_{0,i}$ and Popperian falsifier for every metric).
2. **JCGM 200:2012 (BIPM / IEC / IFCC / ILAC / ISO / IUPAC / IUPAP / OIML).** *International Vocabulary of Metrology — Basic and General Concepts and Associated Terms (VIM), 3rd edition.*  
   — Standardizes measurement uncertainty, traceability, calibration, repeatability, and reproducibility. Grounds **Axioms A1, A4, A7**.
3. **Stevens, S. S. (1946).** On the Theory of Scales of Measurement. *Science*, 103(2684), 677–680.  
   — Defines Nominal, Ordinal, Interval, and Ratio scale admissibility constraints. Prevents invalid averaging of ordinal risk labels (**Axiom A1**).
4. **Verendel, V. (2009).** Quantified Security is a Weak Hypothesis: A Critical Survey of Results and Assumptions. *Proceedings of the 2009 Workshop on New Security Paradigms (NSPW '09)*, pp. 37–50.  
   — Reviews 1981–2008 security quantification and demonstrates the pervasive lack of empirical validation against real adversarial operational data.
5. **Pfleeger, S. L., & Cunningham, R. K. (2010).** Why Measuring Security is Hard. *IEEE Security & Privacy*, 8(4), 46–54.  
   — Identifies multidimensionality, emergence, and E-system adversarial co-evolution as core reasons static security scores lose validity.
6. **Pendleton, M., Garcia-Lebron, R., Cho, J.-H., & Xu, S. (2016).** A Survey on Systems Security Metrics. *ACM Computing Surveys*, 49(4), Article 62.  
   — Organizes security measurement into vulnerability, defense, threat, and situation metrics—highlighting the gap between theoretical metrics and validated deployment.
7. **Manheim, D., & Garrabrant, S. (2018).** Categorizing Variants of Goodhart's Law. *arXiv:1803.04585*.  
   — Formalizes Regressional, Extremal, Causal, and Adversarial Goodhart failures. Grounds **Axiom A5** (dual counter-metric coupling) and `AM-69` (`AGDI`).
8. **NIST (2024).** *NIST SP 800-55 Vol. 1 & Vol. 2: Measurement Guide for Information Security.* National Institute of Standards and Technology.  
   — Standardizes repeatable organizational security measurement programs, metric lifecycle governance, and operational tracking.

---

## Pillar 2: Statistical Inference, Base-Rate Theory & Species Discovery

9. **Axelsson, S. (2000).** The Base-Rate Fallacy and the Difficulty of Intrusion Detection. *ACM Transactions on Information and System Security (TISSEC)*, 3(3), 186–205.  
   — Derives the exact operational ceiling imposed on intrusion-detection false-alarm rates when attack prevalence $\pi$ is small. Grounds **Theorem 2** and `AM-07` (`PPV_pi`).
10. **Clopper, C. J., & Pearson, E. S. (1934).** The Use of Confidence or Fiducial Limits Illustrated in the Case of the Binomial. *Biometrika*, 26(4), 404–413.  
    — Exact conservative finite-sample confidence intervals via binomial CDF inversion, valid even when observed failures $k = 0$. Grounds **Theorem 4** and `audit_stats.clopper_pearson_ci`.
11. **Wilson, E. B. (1927).** Probable Inference, the Law of Succession, and Statistical Inference. *Journal of the American Statistical Association*, 22(158), 209–212.  
    — Score confidence interval avoiding boundary collapse at extreme proportions.
12. **McNemar, Q. (1947).** Note on the Sampling Error of the Difference Between Correlated Proportions or Percentages. *Psychometrika*, 12(2), 153–157.  
    — Paired binary hypothesis test essential for comparing `M_k` vs. `M_0` or ablation variants on identical corpora (`audit_stats.mcnemar_exact_pvalue`).
13. **Brier, G. W. (1950).** Verification of Forecasts Expressed in Terms of Probability. *Monthly Weather Review*, 78(1), 1–3.  
    — Strictly proper quadratic scoring rule assessing probabilistic calibration and sharpness (`AM-14`).
14. **Cohen, J. (1960).** A Coefficient of Agreement for Nominal Scales. *Educational and Psychological Measurement*, 20(1), 37–46.  
    — Chance-corrected inter-rater/inter-auditor reliability $\kappa$ (`AM-71`).
15. **Good, I. J. (1953).** The Population Frequencies of Species and the Estimation of Population Parameters. *Biometrika*, 40(3–4), 237–264.  
    — Establishes the Good–Turing estimator of unseen-species probability mass from singleton counts $f_1 / N$ (`AM-68`).
16. **Chao, A. (1984).** Nonparametric Estimation of the Number of Classes in a Population. *Scandinavian Journal of Statistics*, 11(4), 265–270.  
    — Lower bound on undiscovered discrete classes/failure modes using singletons and doubletons (`audit_stats.chao1_unseen_lower_bound`).
17. **Böhme, M., & Falk, B. (2020).** Fuzzing: On the Exponential Cost of Vulnerability Discovery. *Proceedings of the 28th ACM Joint Meeting on European Software Engineering Conference and Symposium on the Foundations of Software Engineering (ESEC/FSE 2020)*, pp. 713–724.  
    — Demonstrates that discovering linearly more *new* bugs requires exponentially more compute, establishing **STADS** ecological stopping criteria for security auditing.
18. **Pickands, J. (1975).** Statistical Inference Using Extreme Order Statistics. *Annals of Statistics*, 3(1), 119–131.  
    — Establishes Generalized Pareto Distribution (GPD) asymptotics for Peaks-Over-Threshold tail extrapolation (`AM-51`).
19. **Balkema, A. A., & de Haan, L. (1974).** Residual Life Time at Great Age. *Annals of Probability*, 2(5), 792–804.  
    — Co-establishes the Pickands–Balkema–de Haan extreme-value theorem justifying POT-GPD tail latency and energy bounding.
20. **Vovk, V., & Wang, R. (2021).** E-Values: Calibration, Combination, and Applications. *Annals of Statistics*, 49(3), 1736–1754.  
    — Dependence-safe e-value combination rules (arithmetic mean under arbitrary dependence; product under independence). Grounds **Theorem 3** and `AM-13`.
21. **Ramdas, A., Grünwald, P., Vovk, V., & Shafer, G. (2023).** Game-Theoretic Statistics and Safe Anytime-Valid Inference. *Statistical Science*, 38(4), 576–601.  
    — Unified survey of test supermartingales, e-processes, and Ville's inequality enabling valid continuous auditing under optional stopping.
22. **Shin, J., Ramdas, A., & Rinaldo, A. (2024).** E-Detectors: A Nonparametric Framework for Sequential Change-Point Detection. *New England Journal of Statistics in Data Science*, 2(2), 229–260.  
    — Sequential change-point e-detectors supporting bounded-false-alarm stream monitoring and continuous regression auditing (`AM-13`, `AM-17`).
23. **Angelopoulos, A. N., Bates, S., Fisch, A., Lei, L., & Schuster, T. (2024).** Conformal Risk Control. *International Conference on Learning Representations (ICLR 2024)*.  
    — Distribution-free finite-sample upper bounds on expected monotone loss/risk for threshold calibration (`AM-18`).
24. **Jøsang, A. (2016).** *Subjective Logic: A Formalism for Reasoning Under Uncertainty.* Springer.  
    — Formalizes binomial/multinomial opinions $\omega = (b, d, u, a)$ separating belief, disbelief, and epistemic vacuity. Grounds **Axiom A8** and `AM-15`.
25. **Jøsang, A., Cho, J.-H., & Chen, F. (2018).** Uncertainty Characteristics of Subjective Opinions. *IEEE 21st International Conference on Information Fusion (FUSION 2018)*, pp. 1998–2005.  
    — Separates **vacuity** (lack of evidence) from **dissonance** (conflicting strong evidence), enabling exact conflict auditing (`AM-15`).

---

## Pillar 3: Adversarial ML, Experimental Bias & Malware Evaluation

26. **Pendlebury, F., Pierazzi, F., Jordaney, R., Kinder, J., & Cavallaro, L. (2019).** TESSERACT: Eliminating Experimental Bias in Malware Classification across Space and Time. *28th USENIX Security Symposium (USENIX Security 2019)*, pp. 729–746.  
    — Exposes spatial and temporal leakage in malware benchmarks and defines **Area Under Time ($\text{AUT}$)** (`AM-11`).
27. **Carlini, N., Athalye, A., Papernot, N., Brendel, W., Rauber, J., Tsipras, D., Goodfellow, I., Mądry, A., & Kurakin, A. (2019).** On Evaluating Adversarial Robustness. *arXiv:1902.06705*.  
    — Establishes mandatory adaptive white-box threat modeling and defense-aware stress testing (`AM-12`, `AM-72`).
28. **Arp, D., Quiring, E., Pendlebury, F., Warnecke, A., Pierazzi, F., Wressnegger, C., Cavallaro, L., & Rieck, K. (2022).** Dos and Don'ts of Machine Learning in Computer Security. *31st USENIX Security Symposium (USENIX Security 2022)*, pp. 3971–3988.  
    — Empirical audit of 30 top-tier security papers codifying 10 ML evaluation pitfalls (`AM-16`, `AM-67`, `AM-70`).
29. **Incer, I., Theodorides, M., Afroz, S., & Wagner, D. (2018).** Adversarially Robust Malware Detection Using Monotonic Classification. *Proceedings of the 4th ACM International Workshop on Security and Privacy Analytics (IWSPA 2018)*, pp. 54–61.  
    — Proves that monotone non-decreasing accumulators eliminate padding and benign-feature-addition evasion (`AM-10`).
30. **Cozzi, E., Graziano, M., Fratantonio, Y., & Balzarotti, D. (2018).** Understanding Linux Malware. *2018 IEEE Symposium on Security and Privacy (S&P)*, pp. 161–175.  
    — First large-scale multi-architecture measurement study (10,548 samples) characterizing Linux ELF malware behaviors, packing, and evasion.
31. **Mantovani, A., Aonzo, S., Ugarte-Pedrero, X., Merlo, A., & Balzarotti, D. (2020).** Prevalence and Impact of Low-Entropy Packing Schemes in the Malware Ecosystem. *Proceedings of the Network and Distributed System Security Symposium (NDSS 2020)*.  
    — Shows >30% of low-entropy malware uses runtime packing to defeat Shannon entropy gates (`AM-21`).
32. **Jana, S., & Shmatikov, V. (2012).** Abusing File Processing in Malware Detectors for Fun and Profit. *2012 IEEE Symposium on Security and Privacy (S&P)*, pp. 80–94.  
    — Defines Chameleon (type-confusion) and Werewolf (parser-differential) AV bypasses (`AM-19`).
33. **Sassaman, L., Patterson, M. L., Bratus, S., & Locasto, M. E. (2013).** Security Applications of Formal Language Theory. *IEEE Systems Journal*, 7(3), 489–500.  
    — Establishes LangSec principles requiring unambiguous, strict-grammar parsers at trust boundaries (`AM-19`, `AM-24`).
34. **Killick, R., Fearnhead, P., & Eckley, I. A. (2012).** Optimal Detection of Changepoints with a Linear Computational Cost. *Journal of the American Statistical Association (JASA)*, 107(500), 1590–1598.  
    — Introduces PELT exact $O(n)$ change-point segmentation for size-invariant streaming scanning (`AM-20`).
35. **Shannon, C. E. (1948).** A Mathematical Theory of Communication. *Bell System Technical Journal*, 27(3–4), 379–423, 623–656.  
    — Establishes fundamental entropy limits explaining why headerless CSPRNG and compressed streams cannot be reliably distinguished statically.
36. **Rényi, A. (1961).** On Measures of Entropy and Information. *Proceedings of the Fourth Berkeley Symposium on Mathematical Statistics and Probability*, Vol. 1, pp. 547–561.  
    — Generalized entropy spectrum $(H_0, H_1, H_2, H_\infty)$ detecting skewed low-entropy encodings (`AM-21`).
37. **Lin, J. (1991).** Divergence Measures Based on the Shannon Entropy. *IEEE Transactions on Information Theory*, 37(1), 145–151.  
    — Symmetric bounded Jensen–Shannon divergence for headerless byte-distribution classification (`AM-19`, `AM-21`).
38. **Friedman, W. F. (1922).** *The Index of Coincidence and Its Applications in Cryptography.* Riverbank Publications No. 22.  
    — Statistical lag-$k$ coincidence basis for blind repeating-key XOR detection (`AM-21`).

---

## Pillar 4: Autonomous AI Offense & Confused-Deputy Security

39. **Greshake, K., Abdelnabi, S., Mishra, S., Endres, C., Holz, T., & Fritz, M. (2023).** Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection. *Proceedings of the 16th ACM Workshop on Artificial Intelligence and Security (AISec 2023)*, pp. 79–90.  
    — Formalizes indirect prompt injection turning benign LLM-integrated tools into confused deputies (`AM-12`, `AM-30`).
40. **Fang, R., Bindu, R., Gupta, A., & Kang, D. (2024).** LLM Agents can Autonomously Exploit One-day Vulnerabilities. *arXiv:2404.08144*.  
    — Empirically demonstrates autonomous LLM agents exploiting real CVEs from public advisories (`AM-25`).
41. **Zhang, A. K., Perry, N., Dulepet, R., Ji, J., Menders, C., Lin, J. W., Jones, E., Hussein, G., Liu, S., Jasper, D., Pura, P., Ngo, T., Chen, A., et al. (2025).** Cybench: A Framework for Evaluating Cybersecurity Capabilities and Risks of Language Models. *International Conference on Learning Representations (ICLR 2025)*.  
    — Standardized benchmark framework evaluating autonomous LLM agent capabilities on CTF/exploit tasks.
42. **Debenedetti, E., Shumailov, I., Carlini, N., Radebaugh, A., Tramèr, F., et al. (2025).** Defeating Prompt Injections by Design (CaMeL). *arXiv:2503.18813*.  
    — Architectural separation of trusted control flow from untrusted data flow and capability-based exfiltration prevention (`AM-30`, `AM-39`).

---

## Pillar 5: Provenance Auditing, EDR Assessment & Cross-View Forensics

43. **Garfinkel, T., & Rosenblum, M. (2003).** A Virtual Machine Introspection Based Architecture for Intrusion Detection. *Proceedings of the Network and Distributed System Security Symposium (NDSS 2003)*.  
    — Introduces out-of-band hypervisor introspection establishing the canonical cross-view truth oracle (`AM-02`, `AM-44`).
44. **Karantzas, G., & Patsakis, C. (2021).** An Empirical Assessment of Endpoint Security Systems Against Advanced Persistent Threats Attack Vectors. *Journal of Cybersecurity and Privacy*, 1(3), 387–421.  
    — Empirically documents telemetry blinding, EDR tampering, and APT detection gaps across commercial endpoint security tools (`AM-01`, `AM-37`).
45. **Inam, M. A., Chen, Y., Goyal, A., Liu, J., Mink, J., Michael, N., Gaur, S., Bates, A., & Hassan, W. U. (2023).** SoK: History is a Vast Early Warning System: Auditing the Provenance of System Intrusions. *2023 IEEE Symposium on Security and Privacy (S&P)*, pp. 307–325.  
    — Systematizes provenance-auditing pipelines and quantifies efficiency-vs-detection trade-offs in audit log reduction (`AM-01`, `AM-04`, `AM-06`).
46. **Milajerdi, S. M., Gjomemo, R., Eshete, B., Sekar, R., & Venkatakrishnan, V. N. (2019).** HOLMES: Real-Time APT Detection through Correlation of Suspicious Information Flows. *2019 IEEE Symposium on Security and Privacy (S&P)*, pp. 1137–1152.  
    — High-level scenario-graph correlation across low-level OS events (`AM-04`, `AM-25`).
47. **Hassan, W. U., Guo, S., Li, D., Chen, Z., Jee, K., Li, Z., & Bates, A. (2019).** NoDoze: Combatting Threat Alert Fatigue with Automated Provenance Triage. *Proceedings of the Network and Distributed System Security Symposium (NDSS 2019)*.  
    — Quantifies alert-fatigue reduction via contextual rarity scoring (`AM-65`).
48. **Li, S., Dong, F., Xiao, X., Wang, H., Shao, F., Li, J., Chen, X., & Chen, T. (2024).** NODLINK: An Online System for Fine-Grained APT Attack Detection and Investigation. *Proceedings of the Network and Distributed System Security Symposium (NDSS 2024)*.  
    — Online Steiner-tree-style provenance attack-graph recovery under strict throughput constraints (`AM-25`).

---

## Pillar 6: Crash-Consistency, Hardware Root-of-Trust & Decision Theory

49. **Parno, B., McCune, J. M., & Perrig, A. (2010).** Bootstrapping Trust in Commodity Computers. *2010 IEEE Symposium on Security and Privacy (S&P)*, pp. 414–429.  
    — Defines measured boot, TPM attestation invariants, and residual TOCTOU/firmware limits (`AM-43`).
50. **Pillai, T. S., Chidambaram, V., Alagappan, R., Al-Kiswany, S., Arpaci-Dusseau, A. C., & Arpaci-Dusseau, R. H. (2014).** All File Systems Are Not Created Equal: On the Complexity of Crafting Crash-Consistent Applications. *11th USENIX Symposium on Operating Systems Design and Implementation (OSDI 2014)*, pp. 433–448.  
    — Systematic crash-image fault injection (`fsync` file + directory ordering) informing `AM-46` and Protocol `P5`.
51. **Howard, R. A. (1966).** Information Value Theory. *IEEE Transactions on Systems Science and Cybernetics*, 2(1), 22–26.  
    — Grounds decision-theoretic Value-of-Information cueing (`AM-54`) trading diagnostic gain against energy/compute cost.

---

## Pillar 7: Energy Physics, Silicon Telemetry & Systems Efficiency

52. **Le Sueur, E., & Heiser, G. (2011).** Slow Down or Sleep, That Is the Question. *2011 USENIX Annual Technical Conference (USENIX ATC 2011)*.  
    — Demonstrates Race-to-Idle and deep package sleep dominance over DVFS frequency scaling on modern processors (`AM-49`, `AM-50`).
53. **Carroll, A., & Heiser, G. (2010).** An Analysis of Power Consumption in a Smartphone. *2010 USENIX Annual Technical Conference (USENIX ATC 2010)*.  
    — Subsystem-level power breakdown methodology informing component-attributed energy auditing (`AM-50`).
54. **Horowitz, M. (2014).** Computing's Energy Problem (and what we can do about it). *IEEE International Solid-State Circuits Conference (ISSCC 2014)*, pp. 10–14.  
    — Canonical pJ/op and memory-hierarchy energy costs demonstrating why SRAM/L1-resident filtering beats DRAM/flash sweeps by orders of magnitude (`AM-50`, `AM-52`).

---

## Pillar 8: Usable Security, Alert Fatigue & Display-Integrity Attacks

55. **Herley, C. (2009).** So Long, and No Thanks for the Externalities: The Rational Rejection of Security Advice by Users. *Proceedings of the 2009 Workshop on New Security Paradigms (NSPW '09)*, pp. 133–144.  
    — Establishes user time and false-alarm cost as first-class security constraints (`AM-65`).
56. **Akhawe, D., & Felt, A. P. (2013).** Alice in Warningland: A Large-Scale Field Study of Browser Security Warning Effectiveness. *22nd USENIX Security Symposium (USENIX Security 2013)*, pp. 257–272.  
    — Large-scale field evidence on warning comprehension, click-through behavior, and alert-fatigue erosion (`AM-55`, `AM-56`).
57. **Boucher, N., Shumailov, I., Anderson, R., & Papernot, N. (2022).** Trojan Source: Invisible Vulnerabilities. *2022 IEEE Symposium on Security and Privacy (S&P)*, pp. 1019–1034.  
    — Formalizes Unicode Bidi/invisible-character spoofing attacks against human code and alert reviewers (`AM-57`).

---

## Pillar 9: Anytime-Valid Betting, Tamper-Evident Logs, Near-Duplicate Guarding, Selective Testing & MCP Security

58. **Waudby-Smith, I., & Ramdas, A. (2024).** Estimating means of bounded random variables by betting. *Journal of the Royal Statistical Society: Series B (Statistical Methodology)*, 86(1), 1–27. DOI: `10.1093/jrsssb/qkad009` (arXiv:2010.09686).  
    — Derives predictable plug-in betting martingales yielding exact anytime-valid confidence sequences for bounded metrics (`stats.betting_martingale_eprocess`).
59. **Crosby, S. A., & Wallach, D. S. (2009).** Efficient Data Structures for Tamper-Evident Logging. *18th USENIX Security Symposium (USENIX Security '09)*, pp. 317–334.  
    — Grounds append-only history trees and Merkle audit logs detecting truncation, deletion, and retroactive mutation (`audit_lab/ledger.py`).
60. **Broder, A. Z. (1997).** On the Resemblance and Containment of Documents. *Proceedings of the IEEE International Conference on Compression and Complexity of Sequences (SEQUENCES '97)*, pp. 21–29.  
    — Introduces MinHash sketching for Jaccard similarity estimation, underpinning structural near-duplicate leakage detection (`AM-67`, `H4b`).
61. **Allamanis, M. (2019).** The Adverse Effects of Code Duplication in Machine Learning Models of Code. *Proceedings of the 2019 ACM SIGPLAN International Symposium on New Ideas, New Paradigms, and Reflections on Programming and Software (Onward! 2019)*, pp. 143–153.  
    — Demonstrates how near-duplicate train/test overlap inflates reported generalization scores, justifying structural corpus disjointness (`AM-67`).
62. **Rothermel, G., & Harrold, M. J. (1997).** A Safe, Efficient Regression Test Selection Technique. *ACM Transactions on Software Engineering and Methodology (TOSEM)*, 6(2), 173–210.  
    — Formalizes safe regression test selection guaranteeing recall of fault-revealing tests while skipping unaffected suites (`H10`).
63. **Gligoric, M., Eloussi, L., & Marinov, D. (2015).** Practical Regression Test Selection with Dynamic File Dependencies (Ekstazi). *Proceedings of the 2015 International Symposium on Software Testing and Analysis (ISSTA 2015)*, pp. 211–222. DOI: `10.1145/2771783.2771784`.  
    — Shows lightweight file-dependency regression selection achieves strong speedups without sacrificing safety (`runner.select_domains_for_diff`).
64. **Machalica, M., Samylkin, A., Porth, M., & Chandra, S. (2019).** Predictive Test Selection. *Proceedings of the 41st International Conference on Software Engineering: Software Engineering in Practice (ICSE-SEIP 2019)*, pp. 91–100.  
    — Motivates change-impact-driven selective execution under bounded CI compute budgets (`Suite F`, `22.63×` mean speedup).
65. **Frik, A., Nurgalieva, L., Bernd, J., Lee, J. S., Schaub, F., & Egelman, S. (2019).** Privacy and Security Threat Models and Mitigation Strategies of Older Adults. *15th Symposium on Usable Privacy and Security (SOUPS 2019)*, USENIX Association.  
    — Empirically characterizes older-adult threat models and warning comprehension needs motivating plain-English reporting (`AM-56`, `AM-65`, `render_elder_report`).
66. **Wang, Z., Gao, Y., Wang, Y., Liu, S., Sun, H., Cheng, H., Shi, G., Du, H., & Li, X.-Y. (2026).** MCPTox: A Benchmark for Tool Poisoning Attack on Real-World MCP Servers. *Proceedings of the AAAI Conference on Artificial Intelligence (AAAI 2026)* (arXiv:2508.14925).  
    — Benchmarks real-world MCP tool-poisoning attacks motivating adversarial indirect-prompt-injection testing (`AM-59`).
67. **Li, X., & Gao, X. (2026).** A First Look at the Security Issues in the Model Context Protocol Ecosystem. *IEEE/IFIP International Conference on Dependable Systems and Networks (DSN 2026)* (arXiv:2510.16558).  
    — Empirical taxonomy of security defects across the MCP ecosystem informing protocol-boundary auditing (`AM-58`, `AM-59`).
