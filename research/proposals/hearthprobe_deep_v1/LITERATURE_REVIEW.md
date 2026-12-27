# Literature Review & Scientific Synthesis: `HearthProbe Deep v1`

**Program:** Pre-Session 12 Scientific Feasibility Study (`research/proposals/hearthprobe_deep_v1/`)  
**Date:** December 27, 2026  
**Scope:** Peer-reviewed information theory, low-entropy packing evasion, streaming change-point forensics, LangSec parser differentials, content-type identification, AI/ML supply-chain security, Subjective Logic & anytime-valid evidential fusion, adversarial monotonicity, Value-of-Information (VoI) sensor cueing, cross-view process provenance, and human-centered natural-language explanations.

---

## 1. Scientific Framing

Static malware scanners typically assume three brittle simplifications: (1) a file can be buffered wholly in RAM under a fixed byte cap, (2) high 0th-order Shannon entropy implies packing/encryption while low entropy implies unpacked code, and (3) a single opaque scalar score (`[0..10]` or "Clean / Malicious") sufficiently communicates risk to human defenders. Decades of peer-reviewed security, statistics, and HCI literature demonstrate why **all three assumptions fail under modern adversarial evasion and massive files**, and supply the mathematical machinery needed for a **size-invariant, high-confidence, plain-English `HearthProbe Deep` tier** integrated with HearthAV's existing engines (`HearthProc`, `HearthMesh`, `HearthShell`, `HearthMem`, `HearthProvenance`, `HearthKernelForensics`, `HearthDetonate`).

---

## 2. Seven-Pillar Literature Survey (38 References)

### 2.1 Information Theory, Low-Entropy Packing & Blind Cryptanalysis

1. **Shannon, C. E. (1948).** *A Mathematical Theory of Communication.* Bell System Technical Journal, 27(3–4), 379–423, 623–656.
   - **Contribution:** Established $H_1(X) = -\sum p_i \log_2 p_i$, conditional entropy $H(X_t \mid X_{t-1})$, mutual information, and the asymptotic source-coding theorem explaining why optimal lossless compression approaches uniform randomness.
   - **Implication:** Explains both our empirical finding in Exp 3 (headerless LZMA and CSPRNG have indistinguishable `comp_ratio = 1.0007` and `mi_lag1 = 2.214`) and why `HearthProbe Deep` must NEVER claim "encrypted" solely from high entropy without structural or dynamic corroboration.
2. **Rényi, A. (1961).** *On Measures of Entropy and Information.* Proc. Fourth Berkeley Symposium on Mathematical Statistics and Probability, Vol. 1, pp. 547–561.
   - **Contribution:** Generalized Shannon entropy into the parameterized family $H_\alpha(X) = \frac{1}{1-\alpha}\log_2 \sum p_i^\alpha$, linking support size ($H_0$), Shannon ($H_1$), collision entropy ($H_2$), and worst-case min-entropy ($H_\infty$).
   - **Implication:** The Rényi spread $\Delta H = H_1 - H_\infty$ and $(H_0, H_2)$ expose skewed encodings (Base64 cipher: $H_0 = 6.0, H_1 = 5.997, \Delta H = 0.204$; byte-stuffed cipher: $H_0 = 6.0, H_1 = 4.486, H_2 = 2.992$) invisible to single-scalar $H_1$.
3. **Mantovani, A., Aonzo, S., Ugarte-Pedrero, X., Merlo, A., & Balzarotti, D. (2020).** *Prevalence and Impact of Low-Entropy Packing Schemes in the Malware Ecosystem.* Proceedings of NDSS 2020.
   - **Contribution:** Analyzed 50,000 low-entropy malware samples and proved **>30% actually employed runtime packing**, defeating Shannon-entropy gates and static ML classifiers alike via padding, byte-stuffing, and reduced-alphabet encodings.
   - **Implication:** Directly explains why HearthProbe's current `h_thresh = 7.65` missed `E03_LOW_ENTROPY_PACKED` (`H1 = 4.9764`) and all 20 `C6_LOW_ENTROPY_STUFFED` blocks in Exp 3—and justifies even/odd sub-stream entropy, non-zero filtered entropy $H_{\text{nz}}$, and nibble-packing compressibility tests, plus differential disk-vs-RAM unpacking (`HearthMem` / MicroVM) for low-entropy stubs.
4. **Lyda, R., & Hamrock, J. (2007).** *Using Entropy Analysis to Find Encrypted and Packed Malware.* IEEE Security & Privacy, 5(2), 40–45.
   - **Contribution:** Popularized sliding-window Shannon entropy profiling for distinguishing native, packed, and encrypted executable sections.
   - **Implication:** Establishes the classic baseline that HearthProbe v4 extends—and that `HearthProbe Deep` must transcend by adding higher-order features and PELT segmentation.
5. **Cilibrasi, R., & Vitányi, P. M. B. (2005).** *Clustering by Compression.* IEEE Transactions on Information Theory, 51(4), 1523–1545.
   - **Contribution:** Formalized Normalized Compression Distance $\text{NCD}(x,y) = (C(xy)-\min(C(x),C(y)))/\max(C(x),C(y))$ as a computable Kolmogorov-similarity metric.
   - **Implication:** Captures redundancy/alphabet structure across obfuscated encodings and informs padding-normalized similarity (resistant to MITRE T1027.001 junk-padding dilution once dead regions are stripped).
6. **Miller, G. A. (1955).** *Note on the Bias of Information Estimates.* Information Theory in Psychology: Problems and Methods, pp. 95–100 (and **Paninski, L., 2003**, *Estimation of Entropy and Mutual Information*, Neural Computation 15(6)).
   - **Contribution:** Derived the finite-sample plug-in bias $(|\mathcal{S}|-1)/(2N \ln 2)$ of empirical entropy and mutual information estimators.
   - **Implication:** Directly explains the `0.186`-bit finite-sample bigram MI bias observed on `C7_BASE64_CIPHER` in Exp 3 (4,096 bins over 16 KiB) and mandates Miller-Madow bias correction before thresholding conditional entropy or MI.
7. **Friedman, W. F. (1922).** *The Index of Coincidence and Its Applications in Cryptography.* Riverbank Publications No. 22.
   - **Contribution:** Introduced the lag-$k$ byte coincidence statistic $IC(k)$ for blind period estimation of polyalphabetic/repeating-key ciphers without known plaintext cribs.
   - **Implication:** Directly validated in Exp 3: `C8_REPEATING_XOR` (lengths 5–53, zero cribs) produced mean `ioc_ratio = 30.023` (vs `1.618` text, `1.776` x86 code), enabling **100.0% exact/harmonic key-length recovery** and **100.0% blind plaintext recovery**.
8. **NIST SP 800-22 Rev. 1a (Bassham et al., 2010) & Walker, J. (2008).** *Statistical Test Suite for Random and Pseudorandom Number Generators* / *ENT Pseudorandom Number Sequence Test Program.*
   - **Contribution:** Standardizes Pearson $\chi^2$, lag-1 serial correlation, and Monte Carlo uniformity diagnostics.
   - **Implication:** Guides multi-feature byte-randomness profiling in `HearthProbe Deep`, paired with our Exp 3 caution against over-interpreting uniformity on headerless LZMA streams.

### 2.2 Size-Invariant Streaming, Change-Point Detection & Storage Hygiene

9. **Killick, R., Fearnhead, P., & Eckley, I. A. (2012).** *Optimal Detection of Changepoints with a Linear Computational Cost.* Journal of the American Statistical Association (JASA), 107(500), 1590–1598.
   - **Contribution:** Introduced **PELT** (Pruned Exact Linear Time), achieving globally optimal penalized change-point segmentation in expected $O(n)$ time via admissible pruning.
   - **Implication:** Validated in Exp 2: across 8,192 streaming blocks (512 MiB), PELT executed in **124.6 ms** with a **2,048× pruning factor** (`16,383` vs `33.56M` naive DP evaluations), **0 B localization error**, and **6.478 MiB** peak Python heap.
10. **Truong, C., Oudre, L., & Vayatis, N. (2020).** *Selective Review of Offline Change Point Detection Methods.* Signal Processing, 167, 107299.
    - **Contribution:** Unified multivariate L2, RBF, and Mahalanobis cost functions with penalty selection (BIC/MBIC) and showed why cost choice governs sensitivity to subtle regime shifts.
    - **Implication:** Explains why Exp 2's 4D entropy/chi2 PELT nailed binary/cipher regimes (`S_128MIB`, `S_512MIB`) while requiring a paired streaming Aho-Corasick anchor channel (or byte-distribution JS-distance) for same-entropy text shifts (`S_1MIB`, `S_40MIB`).
11. **Page, E. S. (1954).** *Continuous Inspection Schemes.* Biometrika, 41(1–2), 100–115.
    - **Contribution:** Formulated online CUSUM sequential shift detection with $O(1)$ per-block memory.
    - **Implication:** Enables constant-memory single-pass scanning on multi-GiB disk images or containers prior to exact PELT refinement on candidate windows.
12. **Cormode, G., & Muthukrishnan, S. (2005).** *An Improved Data Stream Summary: The Count-Min Sketch and Its Applications.* Journal of Algorithms, 55(1), 58–75.
    - **Contribution:** Sublinear-space frequency sketching with explicit $(\epsilon, \delta)$ error guarantees for streaming workloads.
    - **Implication:** Enables tracking rare high-signal n-grams/strings across multi-GiB streams without unbounded hash tables.
13. **Aho, A. V., & Corasick, M. J. (1975).** *Efficient String Matching: An Aid to Bibliographic Search.* Communications of the ACM, 18(6), 333–340.
    - **Contribution:** Linear-time $O(n + m + z)$ multi-pattern automaton scanning with constant state overhead across streaming chunk boundaries.
    - **Implication:** Already present inside Rust `hearth-probe` (`stage1`/`stage2`); extending full-file streaming Aho-Corasick beyond 64 MiB closes `E01`/`E02`/`E09` without heap growth.
14. **Cochran, W. G. (1977).** *Sampling Techniques* (3rd ed.). Wiley.
    - **Contribution:** Exact finite-population hypergeometric sampling probabilities without replacement.
    - **Implication:** Provides honest coverage math for time-budgeted multi-GiB modes (Exp 2: sampling 1,928 blocks in 1,000 ms across a 16 GiB image catches a 16 MiB payload with `P = 0.8491`, but only `0.1072` for a 1 MiB payload—which must be reported explicitly as uncertainty $u$, never as "clean").
15. **Linux `posix_fadvise(2)` & `mincore(2)` Kernel Documentation.**
    - **Contribution:** Advises page-cache eviction (`POSIX_FADV_DONTNEED`) on clean pages so large file scans do not evict user desktop working sets into swap.
    - **Implication:** Proven live in Exp 2: after `os.fsync(fd)` to flush dirty writeback pages, `POSIX_FADV_DONTNEED` evicted **4,096 / 4,096 (100.0%)** resident pages on a 16 MiB ext4 file.

### 2.3 LangSec, Parser Differentials, File Nature & AI/ML Supply-Chain Security

16. **Jana, S., & Shmatikov, V. (2012).** *Abusing File Processing in Malware Detectors for Fun and Profit.* IEEE Symposium on Security and Privacy (S&P 2012), pp. 80–94.
    - **Contribution:** Formalized **Chameleon** (file-type inference confusion) and **Werewolf** (parser-differential) attacks bypassing dozens of AV engines without modifying payload bytes.
    - **Implication:** Motivates replacing extension-dependent dispatch with strict dual-layer grammar validation + headerless content-based statistical fallback (`JS` divergence), plus dedicated LangSec differential fuzzing (Track `R3`).
17. **Sassaman, L., Patterson, M. L., Bratus, S., & Locasto, M. E. (2013).** *Security Applications of Formal Language Theory.* IEEE Systems Journal, 7(3), 489–500.
    - **Contribution:** Articulated LangSec principles: validate inputs strictly against unambiguous grammars; avoid ad-hoc regexes and lenient fallback parsers that diverge from consumers.
    - **Implication:** Guides strict parsing of ZIP/ELF/TAR/PDF/Safetensors/GGUF and fail-closed `incomplete` flags when headers are ambiguous or truncated.
18. **Lin, J. (1991).** *Divergence Measures Based on the Shannon Entropy.* IEEE Transactions on Information Theory, 37(1), 145–151.
    - **Contribution:** Defined symmetric, bounded ($[0, 1]$ bits), smooth **Jensen-Shannon Divergence** $D_{JS}(P \| Q) = \frac{1}{2}D_{KL}(P\|M) + \frac{1}{2}D_{KL}(Q\|M)$.
    - **Implication:** Validated in Exp 4: on 120 real host files stripped of their first 256 bytes and spoofed as `.png`, naive extension+magic collapsed to **16.67%**, while zero-dependency JS-divergence achieved **90.83% exact / 97.50% macro** classification!
19. **Fratantonio, Y., et al. / Google Research — Fratantonio, Invernizzi, Bursztein, & Albertini (2024).** *Magika: AI-Powered Content-Type Detection.* arXiv:2409.13768 / Google Security Blog (Feb 2024).
    - **Contribution:** Demonstrated a compact (~few MB) deep-learning content-type detector running in ~5 ms/CPU achieving ~99% accuracy across 100+ formats including prepended-junk scripts.
    - **Implication:** Validates our layered Roadmap Track `R1`: pair deterministic JS-divergence today with a future zero-unsafe quantized Rust Tiny-Magika model in Session 13+.
20. **Garfinkel, S. L. (2007).** *Carving Contiguous and Fragmented Files with Fast Object Validation.* Digital Investigation, 4(S), S2–S12 (DFRWS 2007).
    - **Contribution:** Paired carving with fast structural validators to keep precision high and latency low.
    - **Implication:** Guides validating every PELT-carved segment (`hearthprobe.scan_bytes` + format parsers) before surfacing alerts.
21. **MITRE ATT&CK v15 — T1027.001 (Binary Padding) & T1036.007 (Double/Masqueraded Extension).**
    - **Contribution:** Catalogs size-inflation evasion past AV scan caps and masquerading attacks.
    - **Implication:** Directly tested in Exp 1 (`E01`, `E02`, `E08`) and closed in Exp 2 & Exp 4.
22. **Trail of Bits (2023–2025).** *Fickling: A Python Pickling Decompiler and Static Analyzer* & **CVE-2025-32434 / CVE-2025-1889.**
    - **Contribution:** Documented why Python `pickle` is a stack VM equivalent to arbitrary code execution, and how `weights_only=True` and naive allowlists faced repeated bypasses.
    - **Implication:** Directly motivates zero-execution `pickletools.genops` opcode auditing (catching `GLOBAL` and `STACK_GLOBAL` sinks without unpickling; `2/2` caught in Exp 4) and future abstract interpretation (`R5`).
23. **Hugging Face (2023) & llama.cpp / GGUF Specification (2023–2025).** *Safetensors* & *GGUF Binary Format Specification.*
    - **Contribution:** Replaced pickle RCE paths with rigid JSON+tensor offset tables (`.safetensors`) and typed binary headers (`.gguf`), while exposing new metadata risks (offset OOB bugs and Jinja2 SSTI in `tokenizer.chat_template`).
    - **Implication:** Implemented & verified in Exp 4 (`B2_BENIGN_SAFETENSORS`, `B3_BENIGN_GGUF_TEMPLATE`, `T3_GGUF_JINJA_SSTI`: `100%` recall, `0%` FPR).
24. **Raff, E., Barker, J., Sylvester, J., Brandon, R., Catanzaro, B., & Nicholas, C. K. (2018).** *Malware Detection by Eating a Whole EXE.* AAAI Workshops (MalConv).
    - **Contribution:** Showed byte-sequence neural models scale to multi-megabyte binaries without manual feature engineering, though vulnerable to appended padding unless constrained.
    - **Implication:** Reinforces keeping future neural classifiers (`R1`) focused on **format/anomaly classification** and **monotone architectures**, rather than uncalibrated whole-file black-box malware verdicts.

### 2.4 Subjective Logic, Anytime-Valid e-Values & Adversarial Monotonicity

25. **Jøsang, A. (2016).** *Subjective Logic: A Formalism for Reasoning Under Uncertainty.* Springer.
    - **Contribution:** Formalized multinomial/binomial opinions $\omega = (b, d, u, a)$ with $b+d+u=1$, projecting to probability $P = b + au$, plus cumulative/averaging fusion and trust discounting.
    - **Implication:** Replaces HearthProbe's opaque scalar score with explicit belief $b$ (malicious evidence), disbelief $d$ (cryptographic provenance), and epistemic uncertainty $u$ (coverage gaps + opaque bytes).
26. **Jøsang, A., Cho, J.-H., & Chen, F. (2018).** *Uncertainty Characteristics of Subjective Opinions.* IEEE FUSION 2018, pp. 1998–2005.
    - **Contribution:** Disentangled **vacuity** (lack of evidence / unread bytes) from **dissonance** (conflicting strong belief and disbelief).
    - **Implication:** Proven in Exp 5: `verified_os_binary` (`pop-system-updater`-class) yields `dissonance = 0.9715` (`b = 0.3934, d = 0.4165`), whereas an identical-signal `/tmp` implant yields `dissonance = 0.0` (`b = 0.7306, d = 0.0`).
27. **Incer, I., Theodorides, M., Afroz, S., & Wagner, D. (2018).** *Adversarially Robust Malware Detection Using Monotonic Classification.* ACM IWSPA 2018, pp. 54–61.
    - **Contribution:** Proved that restricting risk accumulators to monotone non-decreasing functions over malicious features defeats feature-addition/padding evasion attacks mathematically.
    - **Implication:** Guarantees `0` monotonicity violations in Exp 5 (`F1_viol = 0/50`) across null padding, English prose stuffing, library-name stuffing, and comment flooding.
28. **Vovk, V., & Wang, R. (2021).** *E-Values: Calibration, Combination, and Applications.* Annals of Statistics, 49(3), 1736–1754.
    - **Contribution:** Derived dependence-safe merging rules (averaging within dependent families, multiplying orthogonal independent planes) for anytime-valid hypothesis testing.
    - **Implication:** Ensures `HearthProbe Deep`'s output $e_{\text{deep}}$ plugs natively into HearthAV's existing Rust `hearth-fusion::mesh::efuse` (`PER_PLANE_LOG_CAP = 2.15`) without inflating false positives.
29. **Angelopoulos, A. N., Bates, S., Candès, E. J., Jordan, M. I., & Lei, L. (2024).** *Conformal Risk Control.* ICLR 2024.
    - **Contribution:** Provides distribution-free finite-sample upper bounds on expected loss/false-alarm rates for monotone decision thresholds.
    - **Implication:** Provides the calibration framework for `HearthProbe Deep` tier thresholds (`T0`–`T4`) during Session 12 KVM verification.

### 2.5 Value-of-Information (VoI) Cueing & Energy-Efficient Endpoint Defense

30. **Howard, R. A. (1966).** *Information Value Theory.* IEEE Transactions on Systems Science and Cybernetics, 2(1), 22–26.
    - **Contribution:** Formalized the net Value of Information as expected decision gain minus acquisition cost.
    - **Implication:** Directly grounds `CueKind::DeepProbe`: trigger deep scanning automatically ONLY when $(\log e + \gamma u_{\text{fast}})\Delta u_{\text{exp}} - \lambda(\text{power}) E_{\text{deep}} > 0$.
31. **Krause, A., & Guestrin, C. (2009).** *Optimal Value of Information in Graphical Models.* JAIR, 35, 557–591.
    - **Contribution:** Analyzed adaptive submodular sensor scheduling under cost constraints.
    - **Implication:** Validated in Exp 5 using exact `voi.rs` parameters: `V2` cut deep-scan energy **`9.79×`** (`25.66 → 2.62 J/hr`) while escalating **12/12** grey-zone threats at **≤ 1 wake/min**.
32. **Horowitz, M. (2014).** *Computing's Energy Problem (and What We Can Do About It).* IEEE ISSCC 2014, pp. 10–14.
    - **Contribution:** Quantified physical energy hierarchy across ALU vs SRAM vs DRAM/flash access, showing unnecessary memory traffic dominates battery cost.
    - **Implication:** Justifies fast-reject triage (`HearthProbe Fast`) + inode/SHA-256 deduplication + bounded streaming buffers before waking `HearthProbe Deep`.
33. **Le Sueur, E., & Heiser, G. (2011).** *Slow Down or Sleep, That Is the Question.* USENIX ATC 2011, pp. 243–256.
    - **Contribution:** Demonstrated race-to-idle burst coalescing outperforms prolonged low-frequency polling on modern CPUs.
    - **Implication:** Aligns `CueKind::DeepProbe` with `hearth-fusion::mesh::voi`'s existing `25 ms` coalescing window and `21 wakes/min` Battery ceiling.

### 2.6 Cross-View Provenance, Live Process Inspection & Dynamic Unpacking

34. **Wang, Y.-M., Beck, D., Vo, B., Roussev, R., & Verbowski, C. (2005).** *Detecting Stealth Software with Strider GhostBuster.* IEEE/IFIP DSN 2005, pp. 368–377.
    - **Contribution:** Cross-view comparison (`V_live` vs `V_off` / disk vs memory) defeats stealth evasion hidden in a single view.
    - **Implication:** Motivates linking `HearthProbe Deep` directly to `HearthProc` (`proc_inspect.py`) and `HearthMem` (`mem_inspector.py`) to expose running binaries that differ from disk (`memfd`, `(deleted)`, unpacked RWX regions).
35. **Cozzi, E., Graziano, M., Fratantonio, Y., & Balzarotti, D. (2018).** *Understanding Linux Malware.* IEEE S&P 2018, pp. 161–175.
    - **Contribution:** Characterized multi-architecture Linux malware, stripped static ELFs, runtime packing, and living-off-the-land scripting abuse.
    - **Implication:** Reinforces combining Stage 3 ELF/syscall slicing with `HearthShell` AST specialists and optional microVM detonation (`hearthshell_detonate.py`).
36. **Shervashidze, N., Schweitzer, P., van Leeuwen, E. J., Mehlhorn, K., & Borgwardt, K. M. (2011).** *Weisfeiler-Lehman Graph Kernels.* JMLR, 12, 2539–2561.
    - **Contribution:** Linear-time graph similarity kernels capturing structural isomorphism across labeled graphs.
    - **Implication:** Direct foundation for Future R&D Track `R2` (CFG/ACG structural equivalence on stripped binaries resistant to instruction reordering and junk padding).

### 2.7 Human-Centered Explanations & Anti-Spoofing UX

37. **Reiter, E., & Dale, R. (2000).** *Building Natural Language Generation Systems.* Cambridge University Press; & **Miller, T. (2019).** *Explanation in Artificial Intelligence: Insights from the Social Sciences.* Artificial Intelligence, 267, 1–38.
    - **Contribution:** Established deterministic content-planning/realization pipelines (zero hallucination) and showed effective human explanations are **contrastive** (*"why this instead of routine"*), causal, and socially calibrated.
    - **Implication:** Validated in Exp 6: deterministic Zoom-0/1/2 templates achieved **FKGL `1.28`**, **FRE `99.75`**, **`0.00` unexplained acronyms/100w**, **`6.00/6.00` completeness**, and **`0` forbidden reassurance phrases**.
38. **Sunshine, J., Egelman, S., Almuhimedi, H., Atri, N., & Cranor, L. F. (2009).** *Crying Wolf: An Empirical Study of SSL Warning Effectiveness.* 18th USENIX Security Symposium, pp. 399–416.
    - **Contribution:** Demonstrated that false/uncontextualized high-severity warnings rapidly induce habituation and cause users to ignore genuine attacks.
    - **Implication:** Directly explains why Exp 1's **4/60 (6.67%)** uncontextualized T3/T4 OS-binary FPs (`pop-system-updater`, `gnome-shell-perf-tool`, `ssh-add`, `grass78`) must be displayed with `dpkg` provenance and Subjective Logic **Dissonance** rather than raw panic alerts.
