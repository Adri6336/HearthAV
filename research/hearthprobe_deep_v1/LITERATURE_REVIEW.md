# Literature Review & Scientific Synthesis: `HearthProbe Deep v1` (Session 13)

**Program:** Session 13 — `HearthProbe Deep v1` (`research/hearthprobe_deep_v1/`)  
**Date:** December 27, 2026  
**Citations:** **50 peer-reviewed & specification references** (38 foundational references carried forward from Proposal `hearthprobe_deep_v1` + 12 new Session 13 foundations covering nonparametric sequential `e-detectors`, structural entropy wavelets, ML packing limits, PickleBall/Sleepy Pickle, LLM-polymorphic static analysis, sparse I/O, and Conformal/Subjective calibration).

---

## 1. Scientific Framing

Conventional static antivirus engines rest on four fragile assumptions: (1) an entire file fits in RAM under a fixed byte cap (`32–64 MiB`), (2) high 0th-order Shannon entropy distinguishes packed/encrypted malware from clean files, (3) extension or header magic reliably dispatches parsers, and (4) a single scalar score (`[0..10]` or "Clean / Suspicious") communicates risk honestly to ordinary users.

Under AI-assisted APTs and novel malware, **every one of those four assumptions collapses**: bloated sparse/overlay installers evade fixed caps, Mantovani-style low-entropy packers slip past Shannon gates, headerless Chameleon polyglots confuse extension dispatch, LLM-polymorphic rewrites break surface signatures, deserialization VMs (`pickle`, PyTorch `.pt`, `GGUF` `chat_template`) execute arbitrary code inside "data files," and uncontextualized alarms on legitimate OS binaries drive *Crying Wolf* alert fatigue.

`HearthProbe Deep v1` pairs **two-speed inspection** (keeping `HearthProbe Fast` untouched on hot paths and running Deep only on user request or `HearthMesh` `CueKind::DeepProbe` VoI escalation) with mathematically grounded streaming, cryptanalysis, abstract ML-artifact interpretation, cross-engine fusion, Subjective Logic uncertainty, and deterministic plain-English explanations.

---

## 2. Eight-Pillar Literature Survey (50 References)

### 2.1 Information Theory, Structural Entropy, Low-Entropy Packing & Blind Cryptanalysis

1. **Shannon, C. E. (1948).** *A Mathematical Theory of Communication.* Bell System Technical Journal, 27(3–4), 379–423, 623–656. — Established $H_1$, conditional entropy, MI, and the asymptotic source-coding limit showing optimal compression converges to uniform randomness (why headerless LZMA and CSPRNG must both be labeled *"opaque compressed or encrypted"*).
2. **Rényi, A. (1961).** *On Measures of Entropy and Information.* Proc. Fourth Berkeley Symp. Math. Stat. Prob., Vol. 1, pp. 547–561. — Generalized entropy spectrum $(H_0, H_1, H_2, H_\infty)$ exposing skewed encodings (`Base64` cipher, byte-stuffing) invisible to scalar $H_1$.
3. **Mantovani, A., Aonzo, S., Ugarte-Pedrero, X., Merlo, A., & Balzarotti, D. (2020).** *Prevalence and Impact of Low-Entropy Packing Schemes in the Malware Ecosystem.* Proc. NDSS 2020. — Proved **>30%** of 50,000 low-entropy malware samples employed runtime packing (padding, byte-stuffing, reduced-alphabet encodings), motivating even/odd/non-zero sub-stream entropy and nibble-packing tests.
4. **Aghakhani, H., Gritti, F., Mecca, F., Lindorfer, M., Ortolani, S., Balzarotti, D., Vigna, G., & Kruegel, C. (2020).** *When Malware is Packin' Heat: Limits of Machine Learning Classifiers Based on Static Analysis Features.* Proc. NDSS 2020. — ***(New S13)*** Proved static classifiers often conflate *packedness* with *maliciousness*, triggering false positives on legitimate packed software and failing to generalize to unseen packers. Directly mandates our **Aghakhani-safe epistemic rule**: high/anomalous opaque entropy raises uncertainty $u$ and recommends dynamic/cross-view checks (`HearthMem` / opt-in MicroVM) rather than emitting false `T3/T4` panic verdicts.
5. **Sorokin, I. (2011).** *Comparing Files Using Structural Entropy.* Journal in Computer Virology, 7(4), 259–265. — ***(New S13)*** Introduced sequential block-wise entropy profiles capturing spatial layout (peaks/valleys) rather than a single global entropy scalar.
6. **Baysa, D., Low, R. M., & Stamp, M. (2013).** *Structural Entropy and Metamorphic Malware.* Journal of Computer Virology and Hacking Techniques, 9(4), 179–192. — ***(New S13)*** Combined structural entropy streams with **wavelet transforms** to detect localized structural anomalies and metamorphic variants. Grounds our Haar structural entropy wavelet energy score paired with exact PELT.
7. **Lyda, R., & Hamrock, J. (2007).** *Using Entropy Analysis to Find Encrypted and Packed Malware.* IEEE Security & Privacy, 5(2), 40–45. — Classical sliding-window entropy baseline that `HearthProbe Deep` extends.
8. **Cilibrasi, R., & Vitányi, P. M. B. (2005).** *Clustering by Compression.* IEEE Trans. Information Theory, 51(4), 1523–1545. — Formalized Normalized Compression Distance (NCD) as computable Kolmogorov similarity.
9. **Miller, G. A. (1955).** *Note on the Bias of Information Estimates.* Information Theory in Psychology, pp. 95–100. — Finite-sample plug-in bias correction $(|\mathcal{S}|-1)/(2N\ln 2)$ fixing the `0.186`-bit bigram MI bias on Base64 ciphertext.
10. **Paninski, L. (2003).** *Estimation of Entropy and Mutual Information.* Neural Computation, 15(6), 1191–1253. — ***(New S13)*** Established minimax and Miller-Madow convergence properties for discrete entropy/MI estimators under small sample counts ($N \sim 16\text{ KiB}$).
11. **Friedman, W. F. (1922).** *The Index of Coincidence and Its Applications in Cryptography.* Riverbank Publications No. 22. — Lag-$k$ byte coincidence $IC(k)$ enabling crib-free repeating-key XOR length recovery (lengths 2–64). Session 13 adds a mandatory **dual verification gate** (recovered plaintext printability `>= 0.92` OR valid executable/script magic) to eliminate Proposal `H6`'s `2.5%` x86 `.text` false positive.
12. **Bassham, L. E., et al. (2010).** *NIST SP 800-22 Rev. 1a: A Statistical Test Suite for Random and Pseudorandom Number Generators.* NIST. — Standardizes $\chi^2$, serial correlation, and uniformity checks.
13. **Walker, J. (2008).** *ENT: A Pseudorandom Number Sequence Test Program.* Fourmilab. — Reference byte-stream randomness diagnostics baseline.

### 2.2 Size-Invariant Streaming, Sequential `e-Detectors`, Change-Point Detection & Storage Hygiene

14. **Shin, J., Ramdas, A., & Rinaldo, A. (2023/2024).** *E-detectors: A Nonparametric Framework for Sequential Change Detection.* New England Journal of Statistics in Data Science (arXiv:2203.03532). — ***(New S13)*** Constructed nonparametric, anytime-valid sequential analogues of CUSUM and Shiryaev-Roberts charts from mixtures of e-processes, yielding nonasymptotic false-alarm ARL control without parametric pre-change assumptions. Directly grounds our **Battery-optimal `e-detector` early-exit streaming cascade** (stopping deep I/O once verified malicious evidence crosses the calibrated $e$-threshold while never exiting early on a benign prefix!).
15. **Killick, R., Fearnhead, P., & Eckley, I. A. (2012).** *Optimal Detection of Changepoints with a Linear Computational Cost.* JASA, 107(500), 1590–1598. — **PELT** exact penalized linear-time segmentation (`2,048×` pruning factor on 512 MiB files, `0 B` localization error).
16. **Truong, C., Oudre, L., & Vayatis, N. (2020).** *Selective Review of Offline Change Point Detection Methods.* Signal Processing, 167, 107299. — Guides cost/penalty selection and explains why entropy PELT needs a paired anchor/distribution channel for same-entropy text shifts.
17. **Page, E. S. (1954).** *Continuous Inspection Schemes.* Biometrika, 41(1–2), 100–115. — Classical $O(1)$-memory sequential CUSUM foundation.
18. **Cormode, G., & Muthukrishnan, S. (2005).** *An Improved Data Stream Summary: The Count-Min Sketch.* J. Algorithms, 55(1), 58–75. — Sublinear-space frequency sketching for multi-GiB streams.
19. **Aho, A. V., & Corasick, M. J. (1975).** *Efficient String Matching: An Aid to Bibliographic Search.* CACM, 18(6), 333–340. — Linear-time $O(n+m+z)$ multi-pattern streaming automaton with chunk-overlap boundary safety.
20. **Cochran, W. G. (1977).** *Sampling Techniques* (3rd ed.). Wiley. — Exact finite-population hypergeometric hit probability $P(\text{hit} \ge 1)$ for time-budgeted multi-GiB Battery scans.
21. **Linux `lseek(2)` `SEEK_DATA` / `SEEK_HOLE` Specification.** — ***(New S13)*** Allows $O(1)$ zero-read skipping of sparse filesystem extents in bloated installers, VM disk images, and crash dumps without misreporting skipped sparse zeros as unread blind spots.
22. **Linux `posix_fadvise(2)` & `mincore(2)` Kernel Documentation.** — `os.fsync()`-aware `POSIX_FADV_DONTNEED` evicted **`4,096/4,096` (`100%`)** clean pages in Proposal Exp 2 so large scans do not evict user desktop working sets.

### 2.3 LangSec, Parser Differentials, File Nature & Content-Type AI

23. **Jana, S., & Shmatikov, V. (2012).** *Abusing File Processing in Malware Detectors for Fun and Profit.* IEEE S&P 2012, pp. 80–94. — Formalized **Chameleon** (type confusion) and **Werewolf** (parser-differential) AV bypasses.
24. **Sassaman, L., Patterson, M. L., Bratus, S., & Locasto, M. E. (2013).** *Security Applications of Formal Language Theory.* IEEE Systems Journal, 7(3), 489–500. — LangSec strict-grammar validation and fail-closed `incomplete` flags.
25. **Lin, J. (1991).** *Divergence Measures Based on the Shannon Entropy.* IEEE Trans. Information Theory, 37(1), 145–151. — Symmetric bounded Jensen-Shannon Divergence powering our 3-window (head/mid/tail) Chameleon fallback.
26. **Fratantonio, Y., Invernizzi, L., Bursztein, E., & Albertini, A. (2024/2025).** *Magika: AI-Powered Content-Type Detection.* arXiv:2409.13768 / IEEE/ACM ICSE 2025. — Demonstrated ~1 MB model weights running in ~5 ms/CPU at ~99% accuracy using head/mid/tail byte windows. Directly informs our **3-window JS-divergence classifier** today and future quantized Rust Tiny-Magika (`R1`).
27. **Garfinkel, S. L. (2007).** *Carving Contiguous and Fragmented Files with Fast Object Validation.* Digital Investigation, 4(S), S2–S12 (DFRWS 2007). — Guides strict validation of carved PELT/anchor segments before alerting.
28. **MITRE ATT&CK v15 — T1027.001 (Binary Padding) & T1036.007 (Masquerading).** — Canonical adversary tactics tested in our corpus.

### 2.4 AI/ML Supply-Chain Security & LLM-Polymorphic Malware Analysis

29. **Kellass, A. D., Christou, N., Jiang, W., Li, P., Simon, L., David, Y., Kemerlis, V. P., Davis, J. C., & Yang, J. (2025).** *PickleBall: Secure Deserialization of Pickle-based Machine Learning Models.* ACM CCS 2025 (arXiv:2508.15987). — ***(New S13)*** Proved naive model scanners miss obfuscated pickle deserialization paths while overly strict allowlists break benign models (`~45%` of popular models still use pickle). Inspires our bounded **abstract stack interpreter** over `pickletools.genops` tracking `MEMOIZE`/`GET` aliasing, `STACK_GLOBAL`, `INST`, `EXT1/2/4`, `NEWOBJ_EX`, and `BUILD`.
30. **Trail of Bits (2023–2025).** *Fickling: A Python Pickling Decompiler and Static Analyzer* & *Sleepy Pickle* (mid-2024). — ***(New S13)*** Documented in-place model poisoning payloads that modify deserialized ML models silently via `setattr`, `getattr`, `importlib`, `operator.attrgetter`, and forward hooks rather than crashing or invoking `os.system` immediately. Directly drives our Sleepy-Pickle opcode/attribute-chain detector.
31. **CVE-2025-32434 & CVE-2025-1889 (PyTorch / Picklescan Bypasses).** — Demonstrates why inspecting PyTorch ZIP `data.pkl` members strictly (handling extra members, central-directory tricks, and without decompressing huge tensor blobs) is mandatory.
32. **Hugging Face (2023) & llama.cpp / GGUF Specification (2023–2025).** *Safetensors* & *GGUF v2/v3 Binary Format Specification.* — Grounds uint64 overflow/span-overlap validation for `.safetensors` and Jinja2 SSTI auditing on `.gguf` `tokenizer.chat_template`.
33. **USENIX Security (2024).** *Large Language Models for Code Analysis: Do LLMs Really Do Their Job?* — ***(New S13)*** Critically showed superficial pattern matching breaks under obfuscation/MBA rewriting, reinforcing deterministic AST/PDG/dataflow fusion (`HearthShell` specialists).
34. **Raff, E., et al. (2018).** *Malware Detection by Eating a Whole EXE.* AAAI Workshops (MalConv). — Shows whole-file neural classifiers remain vulnerable to appended padding unless constrained by monotonicity or carving.
35. **USENIX Security (2024/2025) — Malicious PyPI / Supply-Chain Package Detection.** — ***(New S13)*** Highlights living-off-the-land Python/script supply-chain threats caught by AST/taint effect extraction rather than raw signatures.

### 2.5 Subjective Logic, Anytime-Valid `e`-Values, Monotonicity & Conformal Risk Control

36. **Jøsang, A. (2016).** *Subjective Logic: A Formalism for Reasoning Under Uncertainty.* Springer. — Binomial/multinomial opinion $\omega = (b, d, u, a)$ with $b+d+u=1$ and projected probability $P = b + au$.
37. **Jøsang, A., Cho, J.-H., & Chen, F. (2018).** *Uncertainty Characteristics of Subjective Opinions.* IEEE FUSION 2018, pp. 1998–2005. — Separates **vacuity** (unread/opaque gaps) from **dissonance** (verified OS provenance vs static hit conflict).
38. **Incer, I., Theodorides, M., Afroz, S., & Wagner, D. (2018).** *Adversarially Robust Malware Detection Using Monotonic Classification.* ACM IWSPA 2018, pp. 54–61. — Mathematical guarantee that padding/prose/benign-import stuffing cannot reduce risk score or belief $b$.
39. **Vovk, V., & Wang, R. (2021).** *E-Values: Calibration, Combination, and Applications.* Annals of Statistics, 49(3), 1736–1754. — Dependence-safe merging plugging $e_{\text{deep}}$ natively into `hearth-fusion::mesh::efuse` (`PER_PLANE_LOG_CAP = 2.15`).
40. **Angelopoulos, A. N., Bates, S., Candès, E. J., Jordan, M. I., & Lei, L. (2024).** *Conformal Risk Control.* ICLR 2024. — Distribution-free finite-sample upper bounds on expected false-alarm risk across monotone thresholds (`T0–T4`).

### 2.6 Value-of-Information (VoI) Cueing & Energy-Efficient Endpoint Defense

41. **Howard, R. A. (1966).** *Information Value Theory.* IEEE TSSC, 2(1), 22–26. — Net VoI decision threshold for `CueKind::DeepProbe`.
42. **Krause, A., & Guestrin, C. (2009).** *Optimal Value of Information in Graphical Models.* JAIR, 35, 557–591. — Adaptive submodular sensor scheduling cutting energy `>= 8×` while retaining `100%` grey-zone recall.
43. **Horowitz, M. (2014).** *Computing's Energy Problem (and What We Can Do About It).* IEEE ISSCC 2014, pp. 10–14. — Memory/flash I/O dominates battery cost; justifies two-speed triage, `SEEK_HOLE` skipping, `e-detector` early exit, and SHA-256 caching.
44. **Le Sueur, E., & Heiser, G. (2011).** *Slow Down or Sleep, That Is the Question.* USENIX ATC 2011, pp. 243–256. — Race-to-idle burst coalescing matching `voi.rs`'s `25 ms` window and `<= 21 wakes/min` Battery ceiling.

### 2.7 Cross-View Provenance, Live Process Inspection & Binary Graphs

45. **Wang, Y.-M., Beck, D., Vo, B., Roussev, R., & Verbowski, C. (2005).** *Detecting Stealth Software with Strider GhostBuster.* IEEE/IFIP DSN 2005, pp. 368–377. — Cross-view disk-vs-memory comparison (`HearthProc` + `HearthMem` `(dev, ino)` linkage exposing `(deleted)`, `memfd:`, and RWX unpacked code).
46. **Cozzi, E., Graziano, M., Fratantonio, Y., & Balzarotti, D. (2018).** *Understanding Linux Malware.* IEEE S&P 2018, pp. 161–175. — Multi-arch stripped Linux ELF, runtime packing, and script LOTL taxonomy.
47. **Shervashidze, N., Schweitzer, P., van Leeuwen, E. J., Mehlhorn, K., & Borgwardt, K. M. (2011).** *Weisfeiler-Lehman Graph Kernels.* JMLR, 12, 2539–2561. — Linear-time structural graph similarity foundation for future CFG kernels (`R2`).
48. **Linux `pidfd_open(2)` & `/proc/<pid>/maps` ABI Documentation.** — ***(New S13)*** Race-free live process identity pinning during disk-to-memory cross-view inspection.

### 2.8 Human-Centered Explanations & Anti-Spoofing UX

49. **Reiter, E., & Dale, R. (2000).** *Building Natural Language Generation Systems.* Cambridge University Press; **Miller, T. (2019).** *Explanation in Artificial Intelligence: Insights from the Social Sciences.* Artificial Intelligence, 267, 1–38. — Deterministic (zero-hallucination), contrastive 6-question Zoom-0/1/2 templates achieving `FKGL <= 7.0` and `0.00` unexplained acronyms/100w.
50. **Sunshine, J., Egelman, S., Almuhimedi, H., Atri, N., & Cranor, L. F. (2009).** *Crying Wolf: An Empirical Study of SSL Warning Effectiveness.* 18th USENIX Security Symposium, pp. 399–416. — Proves uncontextualized high-severity warnings cause alert fatigue, justifying `dpkg`/`rpm`/`pacman` provenance calibration and Dissonance badges rather than raw panic alerts.
