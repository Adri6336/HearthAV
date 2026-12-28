# HearthAV Master Pertinent Citations Catalog

Verified at commit `4237bf49` (`Desktop 4.1.0~rc2~dev6.4.5`, `Unified Core 0.2.0`).
Total unique pertinent citations and normative standards mapped to production code: **146**.

Each entry maps a peer-reviewed paper, technical report, or normative standard to the live HearthAV subsystem modules that implement it. Entries are consolidated from `research/*/LITERATURE_REVIEW.md` and `research/papers/*.md`.

## Linux Malware & Binary Analysis

| # | Key | Citation | Implementing Modules |
| :---: | :--- | :--- | :--- |
| [1] | `cozzi2018linux` | Cozzi, E., Graziano, M., Fratantonio, Y., & Balzarotti, D. (2018). Understanding Linux Malware. IEEE Symposium on Security and Privacy (IEEE S&P 2018), pp. 161-175. DOI: 10.1109/SP.2018.00054. | `hearthprobe_binary_elf.py, hearthprobe_binary_cpu.py, mem_inspector.py, proc_inspect.py, rescue_pipeline.py` |
| [2] | `hsu2024fileless` | Hsu, F.-H., et al. (2024). Enhancing Linux System Security: A Kernel-Based Approach to Fileless Malware Detection and Mitigation. Electronics, 13(17), 3569. | `mem_inspector.py, proc_inspect.py, gate.bpf.c` |
| [3] | `jary2024so` | Jary, D. (2024). SO That Looks Suspicious: Leveraging Process Memory and Kernel/Usermode Probes to Detect Shared Object Injection at Scale on Linux. Virus Bulletin Conference (VB2024). | `mem_inspector.py, mem_inspector_rules.py, proc_inspect.py` |
| [4] | `armo2025curing` | ARMO Security Research (2025). Curing: Proof-of-Concept Linux Rootkit Using io_uring to Bypass Syscall-Based eBPF Monitors. Technical Security Disclosure (2025); paired with Linux Kernel io_uring(7) & MFD_NOEXEC_SEAL Documentation (kernel.org). | `proc_inspect_rules.py, sensor.bpf.c, 90-hearthav-quiet-shield.conf` |

## Static Inspection & Information Theory

| # | Key | Citation | Implementing Modules |
| :---: | :--- | :--- | :--- |
| [5] | `mantovani2020lowentropy` | Mantovani, A., Aonzo, S., Ugarte-Pedrero, X., Merlo, A., & Balzarotti, D. (2020). Prevalence and Impact of Low-Entropy Packing Schemes in the Malware Ecosystem. Proc. NDSS 2020. | `hearthprobe_deep_rules.py, hearth-probe/src/deep/` |
| [6] | `aghakhani2020packin` | Aghakhani, H., Gritti, F., Mecca, F., Lindorfer, M., Ortolani, S., Balzarotti, D., Vigna, G., & Kruegel, C. (2020). When Malware is Packin' Heat: Limits of Machine Learning Classifiers Based on Static Analysis Features. Proc. NDSS 2020. | `hearthprobe_deep_rules.py, hearthprobe_deep.py` |
| [7] | `shannon1948math` | Shannon, C. E. (1948). A Mathematical Theory of Communication. Bell System Technical Journal, 27(3-4), 379-423, 623-656. | `hearthprobe_binary_cpu.py, hearthprobe_deep_rules.py, hearthprobe_ml.py` |
| [8] | `renyi1961entropy` | Rényi, A. (1961). On Measures of Entropy and Information. Proc. Fourth Berkeley Symp. Math. Stat. Prob., Vol. 1, pp. 547-561. | `hearthprobe_deep_rules.py` |
| [9] | `sorokin2011structural` | Sorokin, I. (2011). Comparing Files Using Structural Entropy. Journal in Computer Virology, 7(4), 259-265. | `hearthprobe_deep_stream.py` |
| [10] | `baysa2013structural` | Baysa, D., Low, R. M., & Stamp, M. (2013). Structural Entropy and Metamorphic Malware. Journal of Computer Virology and Hacking Techniques, 9(4), 179-192. | `hearthprobe_deep_stream.py` |
| [11] | `lyda2007entropy` | Lyda, R., & Hamrock, J. (2007). Using Entropy Analysis to Find Encrypted and Packed Malware. IEEE Security & Privacy, 5(2), 40-45. | `hearthprobe_binary_cpu.py, hearthprobe_deep_stream.py` |
| [12] | `cilibrasi2005ncd` | Cilibrasi, R., & Vitányi, P. M. B. (2005). Clustering by Compression. IEEE Trans. Information Theory, 51(4), 1523-1545. | `hearthprobe_deep_rules.py` |
| [13] | `miller1955bias` | Miller, G. A. (1955). Note on the Bias of Information Estimates. Information Theory in Psychology, pp. 95-100. | `hearthprobe_deep_rules.py` |
| [14] | `paninski2003entropy` | Paninski, L. (2003). Estimation of Entropy and Mutual Information. Neural Computation, 15(6), 1191-1253. | `hearthprobe_deep_rules.py` |
| [15] | `friedman1922ioc` | Friedman, W. F. (1922). The Index of Coincidence and Its Applications in Cryptography. Riverbank Publications No. 22. | `hearthprobe_deep_rules.py, hearth-probe/src/stage1.rs` |
| [16] | `lin1991jsd` | Lin, J. (1991). Divergence Measures Based on the Shannon Entropy. IEEE Trans. Information Theory, 37(1), 145-151. | `hearthprobe_deep_rules.py` |

## Streaming, Change-Point & Sketches

| # | Key | Citation | Implementing Modules |
| :---: | :--- | :--- | :--- |
| [17] | `killick2012pelt` | Killick, R., Fearnhead, P., & Eckley, I. A. (2012). Optimal Detection of Changepoints with a Linear Computational Cost. JASA, 107(500), 1590-1598. | `hearthprobe_deep_stream.py` |
| [18] | `truong2020cpd` | Truong, C., Oudre, L., & Vayatis, N. (2020). Selective Review of Offline Change Point Detection Methods. Signal Processing, 167, 107299. | `hearthprobe_deep_stream.py` |
| [19] | `page1954cusum` | Page, E. S. (1954). Continuous Inspection Schemes. Biometrika, 41(1-2), 100-115. | `hearthprobe_deep_stream.py, hearth-wall` |
| [20] | `cormode2005cms` | Cormode, G., & Muthukrishnan, S. (2005). An Improved Data Stream Summary: The Count-Min Sketch. J. Algorithms, 55(1), 58-75. | `hearthprobe_deep_stream.py, hearth-wall/src/inbound/` |
| [21] | `metwally2005spacesaving` | A. Metwally, D. Agrawal, and A. El Abbadi, "Efficient Computation of Frequent and Top-k Elements in Data Streams (Space-Saving)," ICDT, 2005. | `hearth-wall/src/flood.rs` |
| [22] | `aho1975ac` | Aho, A. V., & Corasick, M. J. (1975). Efficient String Matching: An Aid to Bibliographic Search. CACM, 18(6), 333-340. | `hearthprobe_deep_stream.py, hearth-probe/src/stage1.rs` |
| [23] | `cochran1977sampling` | Cochran, W. G. (1977). Sampling Techniques (3rd ed.). Wiley. | `hearthprobe_deep_stream.py` |
| [24] | `flajolet2007hll` | P. Flajolet, E. Fusy, O. Gandouet, and F. Meunier, "HyperLogLog: The Analysis of a Near-Optimal Cardinality Estimation Algorithm," AOFA, 2007. | `hearth-wall/src/inbound/` |
| [25] | `cohen2003decay` | E. Cohen and M. J. Strauss, "Maintaining Time-Decaying Stream Aggregates," ACM PODS, 2003. | `hearth-wall/src/inbound/, hearth-fusion/src/mesh/` |

## LangSec, Parsers & ML Supply Chain

| # | Key | Citation | Implementing Modules |
| :---: | :--- | :--- | :--- |
| [26] | `jana2012chameleon` | Jana, S., & Shmatikov, V. (2012). Abusing File Processing in Malware Detectors for Fun and Profit. IEEE S&P 2012, pp. 80-94. | `hearthprobe_polyglot.py, hearthprobe_deep_rules.py` |
| [27] | `sassaman2013langsec` | Sassaman, L., Patterson, M. L., Bratus, S., & Locasto, M. E. (2013). Security Applications of Formal Language Theory. IEEE Systems Journal, 7(3), 489-500. | `hearthprobe_archive_formats.py, hearthshell_parser.py, hearth-rawfs` |
| [28] | `fratantonio2025magika` | Fratantonio, Y., Invernizzi, L., Bursztein, E., & Albertini, A. (2024/2025). Magika: AI-Powered Content-Type Detection. arXiv:2409.13768 / IEEE/ACM ICSE 2025. | `hearthprobe_deep_rules.py` |
| [29] | `kellass2025pickleball` | Kellass, A. D., Christou, N., Jiang, W., Li, P., Simon, L., David, Y., Kemerlis, V. P., Davis, J. C., & Yang, J. (2025). PickleBall: Secure Deserialization of Pickle-based Machine Learning Models. ACM CCS 2025 (arXiv:2508.15987). | `hearthprobe_deep_rules.py, hearth-probe/src/deep/` |
| [30] | `trailofbits2024fickling` | Trail of Bits (2023-2025). Fickling: A Python Pickling Decompiler and Static Analyzer & Sleepy Pickle (mid-2024). | `hearthprobe_deep_rules.py` |
| [31] | `incer2018monotone` | Incer, I., Theodorides, M., Afroz, S., & Wagner, D. (2018). Adversarially Robust Malware Detection Using Monotonic Classification. ACM IWSPA 2018, pp. 54-61. | `hearthprobe_deep_rules.py, hearth_immune_ml.py` |
| [32] | `boucher2023trojansource` | Boucher, N., & Anderson, R. (2023). Trojan Source: Invisible Vulnerabilities. 32nd USENIX Security Symposium, pp. 6507-6524. | `hs_lex_core.c, installer_tui_term.py, offline_report.py` |
| [33] | `garfinkel2007carving` | Garfinkel, S. L. (2007). Carving Contiguous and Fragmented Files with Fast Object Validation. Digital Investigation, 4(S), S2-S12 (DFRWS 2007). | `hearthprobe_polyglot.py, hearthprobe_deep_stream.py, hearth-rawfs` |

## Anytime-Valid Statistics & Subjective Logic

| # | Key | Citation | Implementing Modules |
| :---: | :--- | :--- | :--- |
| [34] | `josang2016subjective` | Jøsang, A. (2016). Subjective Logic: A Formalism for Reasoning Under Uncertainty. Springer. | `hearthprobe_deep_rules.py, hearth-fusion/src/mesh/voi.rs` |
| [35] | `josang2018uncertainty` | Jøsang, A., Cho, J.-H., & Chen, F. (2018). Uncertainty Characteristics of Subjective Opinions. IEEE FUSION 2018, pp. 1998-2005. | `hearthprobe_deep_rules.py, hearth_mesh_rules.py` |
| [36] | `vovk2021evalues` | Vovk, V., & Wang, R. (2021). E-values: Calibration, combination and applications. Annals of Statistics, 49(3):1736-1754. | `hearth-fusion/src/mesh/efuse.rs, hearth_mesh_rules.py, hearth-wall` |
| [37] | `wang2022fdr` | Wang, R., & Ramdas, A. (2022). False discovery rate control with e-values. JRSS-B, 84(3):822-852. | `hearth-fusion/src/mesh/efuse.rs` |
| [38] | `ramdas2023savi` | Ramdas, A., Grünwald, P., Vovk, V., & Shafer, G. (2023). Game-Theoretic Statistics and Safe Anytime-Valid Inference. Statistical Science, 38(4):576-601. | `hearth-fusion/src/mesh/efuse.rs, hearth-wall, hearth_immune_ml.py` |
| [39] | `shin2024edetectors` | Shin, J., Ramdas, A., & Rinaldo, A. (2024). E-detectors: A Nonparametric Framework for Sequential Change Detection. NEJSDS (arXiv:2203.03532). | `hearthprobe_deep_stream.py, hearth-fusion/src/mesh/efuse.rs` |
| [40] | `waudbysmith2024betting` | Waudby-Smith, I., & Ramdas, A. (2024). Estimating means of bounded random variables by betting. JRSS-B, 86(1):1-45. | `hearth-fusion/src/mesh/efuse.rs` |
| [41] | `angelopoulos2024crc` | Angelopoulos, A. N., Bates, S., Fisch, A., Lei, L., & Schuster, T. (2024). Conformal Risk Control. ICLR 2024. | `hearth-fusion/src/mesh/efuse.rs, hearthprobe_deep_rules.py` |
| [42] | `shafer2021betting` | Shafer, G. (2021). Testing by betting. JRSS-A, 184(2):407-431. | `hearth-fusion/src/mesh/efuse.rs` |
| [43] | `grunwald2024safe` | Grunwald, P., de Heide, R., & Koolen, W. (2024). Safe Testing. Journal of the Royal Statistical Society Series B, 86(5):1091-1128. | `hearth-fusion/src/mesh/efuse.rs, hearth-wall` |
| [44] | `good1953turing` | Good, I. J. (1953). The Population Frequencies of Species and the Estimation of Population Parameters. Biometrika, 40(3/4), 237-264. | `proc_inspect_vocab.py` |
| [45] | `chao2012coverage` | Chao, A., & Jost, L. (2012). Coverage-Based Rarefaction and Extrapolation: Standardizing Samples by Completeness Rather Than Size. Ecology, 93(12), 2533-2547. | `proc_inspect_vocab.py` |
| [46] | `clopper1934binomial` | Clopper, C. J., & Pearson, E. S. (1934). The Use of Confidence or Fiducial Limits Illustrated in the Case of the Binomial. Biometrika, 26(4), 404-413. | `proc_inspect_rules.py, benchmark reports` |

## Continuous-Time Neural & Monotone Models

| # | Key | Citation | Implementing Modules |
| :---: | :--- | :--- | :--- |
| [47] | `hasani2021ltc` | Hasani, R., Lechner, M., Amini, A., Rus, D., & Grosu, R. (2021). Liquid Time-Constant Networks. AAAI 2021 (arXiv:2006.04439). | `hearth_immune_ml.py (ablated M2 baseline)` |
| [48] | `hasani2022cfc` | Hasani, R., Lechner, M., Amini, A., Liebenwein, L., Ray, A., Tschaikowski, M., Teschl, G., & Rus, D. (2022). Closed-Form Continuous-Time Neural Networks. Nature Machine Intelligence, 4(11), 992-1003. | `hearth_immune_ml.py` |
| [49] | `lechner2020ncp` | Lechner, M., Hasani, R., Amini, A., Henzinger, T. A., Rus, D., & Grosu, R. (2020). Neural Circuit Policies Enabling Auditable Autonomy. Nature Machine Intelligence, 2(10), 642-652. | `hearth_immune_ml.py` |
| [50] | `neil2017delta` | Neil, D., Lee, J. H., Delbruck, T., & Liu, S.-C. (2017). Delta Networks for Optimized Recurrent Network Computation. ICML 2017, pp. 2584-2593. | `hearth_immune_ml.py, mem_inspector.py` |
| [51] | `you2017lattice` | You, S., Ding, D., Canini, K., Pfeifer, J., & Gupta, M. (2017). Deep Lattice Networks and Partial Monotonic Functions. NeurIPS 2017. | `hearth_immune_ml.py` |
| [52] | `feng2024mingru` | Feng, L., Tung, F., Ahmed, M. O., Bengio, Y., & Hajimirsadeghi, H. (2024). Were RNNs All We Needed? (minGRU). arXiv:2410.01201. | `hearth_immune_ml.py (ablated M3/M4 baselines)` |

## Live Memory Forensics & PTEs

| # | Key | Citation | Implementing Modules |
| :---: | :--- | :--- | :--- |
| [53] | `block2017heap` | Block, F., & Dewald, A. (2017). Linux Memory Forensics: Dissecting the User Space Process Heap. Digital Investigation, 22(S), S66-S75 (DFRWS USA 2017). | `mem_inspector.py, mem_inspector_rules.py` |
| [54] | `block2019pte` | Block, F., & Dewald, A. (2019). Windows Memory Forensics: Detecting (Un)Intentionally Hidden Injected Code by Examining Page Table Entries. Digital Investigation, 29(S), S3-S12 (DFRWS USA 2019 Best Paper). DOI: 10.1016/j.diin.2019.04.008. | `mem_inspector.py, proc_inspect.py` |
| [55] | `palutke2020hiding` | Palutke, R., Block, F., Reichenberger, P., & Stripeika, D. (2020). Hiding Process Memory via Anti-Forensic Techniques. FSI: Digital Investigation, 33(S), 301012 (DFRWS USA 2020). | `mem_inspector.py, mem_inspector_rules.py` |
| [56] | `pagani2019whiteboard` | Pagani, F., & Balzarotti, D. (2019). Back to the Whiteboard: A Principled Approach for the Assessment and Design of Memory Forensic Techniques. USENIX Security 2019, pp. 1751-1768. | `mem_inspector.py, proc_inspect.py` |
| [57] | `pagani2019temporal` | Pagani, F., Fedorov, O., & Balzarotti, D. (2019). Introducing the Temporal Dimension to Memory Forensics. ACM TOPS, 22(2), Article 9. | `mem_inspector.py, proc_inspect.py` |

## Provenance Graphs, Orchestration & AI Agents

| # | Key | Citation | Implementing Modules |
| :---: | :--- | :--- | :--- |
| [58] | `milajerdi2019holmes` | Milajerdi, S. M., et al. (2019). HOLMES: Real-time APT Detection through Correlation of Suspicious Information Flows. IEEE S&P 2019. | `hearth-fusion/src/rules.rs, hearth-fusion/src/mesh/` |
| [59] | `hassan2019nodoze` | Hassan, W. U., et al. (2019). NoDoze: Combatting Threat Alert Fatigue with Automated Provenance Triage. NDSS 2019. | `hearth-fusion/src/mesh/, proc_inspect.py` |
| [60] | `hassan2020rapsheet` | Hassan, W. U., Bates, A., & Marino, D. (2020). RapSheet: Tactical Provenance Analysis for EDR Systems. IEEE S&P 2020. | `hearth-fusion/src/mesh/` |
| [61] | `han2020unicorn` | Han, X., et al. (2020). UNICORN: Runtime Provenance-Based Detector for APTs. NDSS 2020. | `hearth-fusion/src/mesh/` |
| [62] | `goyal2023mimicry` | Goyal, A., Han, X., Wang, G., & Bates, A. (2023). Sometimes, You Aren't What You Do: Mimicry Attacks against Provenance Graph HIDS. NDSS 2023. | `hearth-fusion/src/mesh/cluster.rs` |
| [63] | `li2024nodlink` | Li, S., et al. (2024). NODLINK: An Online System for Fine-Grained APT Attack Detection and Investigation. NDSS 2024. | `hearth-fusion/src/mesh/mod.rs, proc_inspect.py` |
| [64] | `cheng2024kairos` | Cheng, Z., et al. (2024). KAIROS: Practical Intrusion Detection and Investigation using Whole-system Provenance. IEEE S&P 2024. | `hearth-fusion/src/mesh/, proc_inspect.py` |
| [65] | `bates2015lpm` | Bates, A., Tian, D. J., Butler, K. R. B., & Moyer, T. (2015). Trustworthy Whole-System Provenance for the Linux Kernel. USENIX Security 2015, pp. 319-334. | `sensor.bpf.c, hearth-fusion` |
| [66] | `pasquier2017camflow` | Pasquier, T., Han, X., Goldstein, M., Moyer, T., Eyers, D., Seltzer, M., & Bacon, J. (2017). Practical Whole-System Provenance Capture (CamFlow). ACM CCS 2017, pp. 405-419. | `sensor.bpf.c, hearth-fusion` |
| [67] | `jia2024magic` | Jia, Z., Xiong, Y., Nan, Y., Zhang, Y., Zhao, J., & Wen, M. (2024). MAGIC: Detecting Advanced Persistent Threats via Masked Graph Representation Learning. USENIX Security 2024. | `proc_inspect_rules.py` |
| [68] | `rehman2024flash` | Rehman, M. U., Ahmadi, H., & Hassan, W. U. (2024). FLASH: A Comprehensive Approach to Intrusion Detection via Provenance Graph Representation Learning. IEEE Symposium on Security and Privacy (IEEE S&P 2024). | `proc_inspect.py` |
| [69] | `hardy1988deputy` | Hardy, N. (1988). The Confused Deputy. ACM SIGOPS OSR, 22(4):36-38. | `hearth-fusion/src/mesh/mod.rs, authority_gate.py` |
| [70] | `greshake2023ipi` | Greshake, K., et al. (2023). Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection. ACM AISec 2023. | `audit_mcp.py, authority_gate.py, hearth-fusion/src/mesh/` |
| [71] | `debenedetti2025camel` | Debenedetti, E., et al. (2025). CaMeL: Defeating Prompt Injections by Design. IEEE SaTML 2025 (arXiv:2503.18813). | `hearth-contain, authority_gate.py, hearth-fusion/src/mesh/` |
| [72] | `deng2024pentestgpt` | Deng, G., et al. (2024). PentestGPT: Evaluating and Harnessing Large Language Models for Automated Penetration Testing. USENIX Security 2024. | `hearth-wall, hearth-fusion/src/mesh/, setup_selfprotect.py` |
| [73] | `fang2024llmagents` | Fang, R., et al. (2024). LLM Agents Can Autonomously Exploit One-day Vulnerabilities. arXiv:2404.08144. | `hearth-wall, hearth-fusion/src/mesh/` |

## Network Defense, Deception & Encrypted C2

| # | Key | Citation | Implementing Modules |
| :---: | :--- | :--- | :--- |
| [74] | `jung2004trw` | J. Jung, V. Paxson, A. W. Berger, and H. Balakrishnan, "Fast Portscan Detection Using Sequential Hypothesis Testing," IEEE Symposium on Security and Privacy (S&P), 2004. | `hearth-wall/src/inbound/` |
| [75] | `staniford2002spice` | S. Staniford, J. A. Hoagland, and J. M. McAlerney, "Practical Automated Detection of Stealthy Portscans" (SPICE), Journal of Computer Security, vol. 10, no. 1-2, 2002 (orig. ACM CCS IDS Workshop 2000). | `hearth-wall/src/inbound/` |
| [76] | `smart2000fp` | M. Smart, G. R. Malan, and F. Jahanian, "Defeating TCP/IP Stack Fingerprinting," USENIX Security Symposium, 2000. | `wall_xdp.bpf.c, hearth-wall/src/inbound/` |
| [77] | `provos2004honeyd` | N. Provos, "A Virtual Honeypot Framework" (Honeyd), USENIX Security Symposium, 2004. | `wall_xdp.bpf.c, deception.py` |
| [78] | `pawlick2019deception` | Pawlick, J., Colbert, E., & Zhu, Q. (2019). A Game-Theoretic Taxonomy and Survey of Defensive Deception for Cybersecurity and Privacy. ACM CSUR, 52(4):1-28. | `deception_decoys.py, wall_xdp.bpf.c, hearth-fusion/src/mesh/efuse.rs` |
| [79] | `aumasson2012siphash` | J.-P. Aumasson and D. J. Bernstein, "SipHash: A Fast Short-Input PRF," INDOCRYPT, LNCS 7668, pp. 489-508, 2012. | `wall_xdp.bpf.c, hearth-wall/src/inbound/` |
| [80] | `hoiland2018xdp` | T. Høiland-Jørgensen, J. D. Brouer, D. Borkmann, J. Fastabend, T. Herbert, D. Ahern, and D. Miller, "The eXpress Data Path: Fast Programmable Packet Processing in the Operating System Kernel," ACM CoNEXT, 2018. | `wall_xdp.bpf.c, hearth-bpf/src/live/wall.rs` |
| [81] | `handley2001nids` | M. Handley, V. Paxson, and C. Kreibich, "Network Intrusion Detection: Evasion, Traffic Normalization, and End-to-End Protocol Semantics," USENIX Security Symposium, 2001 (building on T. Ptacek & T. Newsham, Secure Networks TR, 1998). | `wall_xdp.bpf.c, wall_packets.bpf.c` |
| [82] | `anderson2017tls` | B. Anderson and D. McGrew, "Identifying Encrypted Malware Traffic with Contextual Flow Data" & "Deciphering Malware's Use of TLS (without Decryption)," ACM AISec / CCS, 2016-2017. | `hearth-wall/src/protocol/` |
| [83] | `weiss2024prompt` | Weiss, R., Ayzenshteyn, D., Amit, G., & Mirsky, Y. (2024). What Was Your Prompt? A Remote Keylogging Attack on AI Assistants. USENIX Security '24 / arXiv:2403.09751. | `hearth-wall (agentic C2 FSM)` |
| [84] | `mcdonald2025whisper` | McDonald, G., & Bar Or, J. (2025). Whisper Leak: A Side-Channel Attack on Large Language Models. Microsoft Defender Security Research / arXiv:2511.03675. | `hearth-wall (agentic C2 FSM)` |
| [85] | `zhang2000stepping` | Zhang, Y., & Paxson, V. (2000). Detecting Stepping Stones. USENIX Security '00, pp. 171-184; Paxson, V., & Floyd, S. (1995). Wide-Area Traffic: The Failure of Poisson Modeling. IEEE/ACM ToN, 3(3), pp. 226-244. | `hearth-wall/src/behavior/` |
| [86] | `juels2013honeywords` | A. Juels and R. L. Rivest, "Honeywords: Making Password-Cracking Detectable," ACM CCS, 2013. | `deception_decoys.py` |

## Kernel Confinement, Supply Chain & Authority

| # | Key | Citation | Implementing Modules |
| :---: | :--- | :--- | :--- |
| [87] | `singh2020krsi` | Singh, K. P. (2020). KRSI: Kernel Runtime Security Instrumentation (BPF_PROG_TYPE_LSM). Linux Security Summit / Linux Kernel 5.7+. | `gate.bpf.c, self.bpf.c, net_lsm.bpf.c, wall_identity.bpf.c` |
| [88] | `salaun2021landlock` | Salaün, M. (2021). Landlock LSM: Unprivileged Access Control. Linux Kernel 5.13+ (Documentation/userspace-api/landlock.rst). | `hs_confinement.c, hearth-scan-worker, hearth-contain, hearth-dns` |
| [89] | `saltzer1975protection` | Saltzer, J. H., & Schroeder, M. D. (1975). The Protection of Information in Computer Systems. Proc. IEEE, 63(9), pp. 1278-1308. | `systemd units, hearth-ipc, authority_gate.py` |
| [90] | `pillai2014crash` | Pillai, T. S., Chidambaram, V., Alagappan, R., Al-Kiswany, S., Arpaci-Dusseau, A. C., & Arpaci-Dusseau, R. H. (2014). All File Systems Are Not Created Equal: On the Complexity of Crafting Crash-Consistent Applications. 11th USENIX OSDI 2014, pp. 433-448. | `setup_selfprotect.py, vault.py, ledger.py, hearth-ledger` |
| [91] | `wei2005tocttou` | Wei, J., & Pu, C. (2005). TOCTTOU Vulnerabilities in UNIX-Style File Systems: An Anatomical Study. 4th USENIX FAST 2005, pp. 155-167. | `vault.py, hi_core.c, hearth_immune_persist.py` |
| [92] | `samuel2010tuf` | Samuel, J., Mathewson, N., Cappos, J., & Dingledine, R. (2010). Survivable Key Compromise in Software Update Systems. ACM CCS 2010, pp. 61-72. | `generation.py, hearth-feed, hearth-provenance/src/apt_anchor.rs` |
| [93] | `torresarias2019intoto` | Torres-Arias, S., Afzali, H., Kuppusamy, T. K., Curtmola, R., & Cappos, J. (2019). in-toto: Providing farm-to-table guarantees for bits and bytes. 28th USENIX Security Symposium, pp. 1393-1410. | `hearthshell_provenance.py` |
| [94] | `newman2022sigstore` | Newman, Z., Meyers, J. S., & Torres-Arias, S. (2022). Sigstore: Software Signing for Everybody. ACM CCS 2022, pp. 2353-2367. | `hearthshell_provenance.py` |
| [95] | `lamb2022repro` | Lamb, C., & Zacchiroli, S. (2022). Reproducible Builds: Increasing the Integrity of Software Supply Chains. IEEE Software, 39(2), pp. 62-70. | `build-release.sh, release-sign.py, build_hs_atlas.py` |
| [96] | `ladisa2023supplychain` | Ladisa, P., Plate, H., Martinez, M., & Barais, O. (2023). SoK: Taxonomy of Attacks on Open-Source Software Supply Chains. IEEE S&P 2023, pp. 1509-1526. | `hearthshell_provenance.py, rescue_provenance.py` |
| [97] | `barbosa2021fido2` | Barbosa, M., Boldyreva, A., Chen, S., & Warinschi, B. (2021). Provable Security Analysis of FIDO2. CRYPTO 2021, LNCS 12826, pp. 125-156. | `authority_gate.py, hearth-trust, ssh_sk_migrate.py` |
| [98] | `bindel2023fido2` | Bindel, N., Cremers, C., & Zhao, M. (2023). FIDO2, CTAP 2.1, and WebAuthn 2: Provable Security and Post-Quantum Instantiation. IEEE S&P 2023, pp. 1190-1207. | `authority_gate.py, hearth-trust` |

## Offline Forensics, TPM & Cross-View

| # | Key | Citation | Implementing Modules |
| :---: | :--- | :--- | :--- |
| [99] | `garfinkel2003vmi` | Garfinkel, T., & Rosenblum, M. (2003). A Virtual Machine Introspection Based Architecture for Intrusion Detection. NDSS 2003, pp. 191-206. | `hearthboot-guardian, hearth-crossview, rescue_pipeline.py` |
| [100] | `wang2005ghostbuster` | Wang, Y.-M., Beck, D., Vo, B., Roussev, R., & Verbowski, C. (2005). Detecting Stealth Software with Strider GhostBuster. IEEE/IFIP DSN 2005, pp. 368-377 (MSR-TR-2004-127). | `crossview_snap.py, hearth-crossview, proc_inspect.py, hearthprobe_deep.py` |
| [101] | `petroni2004copilot` | Petroni, N. L., Jr., Fraser, T., Molina, J., & Arbaugh, W. A. (2004). Copilot: A Coprocessor-based Kernel Runtime Integrity Monitor. 13th USENIX Security Symposium, pp. 179-194. | `hearthboot-guardian, hearth_rescue, proc_inspect.py` |
| [102] | `parno2010boot` | Parno, B., McCune, J. M., & Perrig, A. (2010). Bootstrapping Trust in Modern Computers. IEEE S&P 2010 / Springer Synthesis Lectures on Information Security, Privacy, and Trust. | `hearth-tpm-attest, tpm2_lsk.py, hearthboot-guardian` |
| [103] | `sailer2004ima` | Sailer, R., Zhang, X., Jaeger, T., & van Doorn, L. (2004). Design and Implementation of a TCG-based Integrity Measurement Architecture. 13th USENIX Security Symposium, pp. 223-238. | `hearth-tpm-attest, tpm2_lsk.py` |
| [104] | `boone2018tpmgenie` | Boone, J. (2018). TPM Genie: Interposer Attacks Against the Trusted Platform Module Serial Bus. CanSecWest 2018 / NCC Group. | `hearth-tpm-attest/src/hw.rs (SRK-salted CFB128)` |
| [105] | `carrier2005fs` | Carrier, B. (2005). File System Forensic Analysis. Addison-Wesley Professional. | `hearth-rawfs/{gpt,ext4,fat32,btrfs,xfs}.rs` |
| [106] | `fairbanks2012ext4` | Fairbanks, K. D. (2012). An Analysis of Ext4 for Digital Forensics. Digital Investigation, 9(S), S118-S130 (DFRWS 2012). | `hearth-rawfs/src/ext4.rs, recovery.py` |
| [107] | `rodeh2013btrfs` | Rodeh, O., Bacik, J., & Mason, C. (2013). BTRFS: The Linux B-Tree Filesystem. ACM TOS, 9(3), Article 9. | `hearth-rawfs/src/btrfs.rs, boot_rescue/rescue/` |
| [108] | `sweeney1996xfs` | Sweeney, A., Doucette, D., Hu, W., Anderson, C., Nishimoto, M., & Peck, G. (1996). Scalability in the XFS File System. USENIX ATC 1996, pp. 1-14. | `hearth-rawfs/src/xfs.rs, boot_rescue/rescue/` |
| [109] | `thierry2022macb` | Thierry, A., & Müller, T. (2022). A Systematic Approach to Understanding MACB Timestamps on Unix-like Systems. FSI: Digital Investigation, 40(S), 301338 (DFRWS EU 2022). | `hearth-rawfs/src/macb.rs` |
| [110] | `kim1994tripwire` | Kim, G. H., & Spafford, E. H. (1994). The Design and Implementation of Tripwire: A File System Integrity Checker. 2nd ACM Conference on Computer and Communications Security (CCS 1994), pp. 18-29. | `hearth-provenance/src/apt_anchor.rs, rescue_provenance.py` |

## Energy, Thermal Physics & Battery Control

| # | Key | Citation | Implementing Modules |
| :---: | :--- | :--- | :--- |
| [111] | `horowitz2014energy` | Horowitz, M. (2014). Computing's Energy Problem (and what we can do about it). IEEE ISSCC 2014, pp. 10-14. | `hearth_immune_ml.py, mem_inspector.py, hearth-wall, hearth-fusion/src/mesh/voi.rs` |
| [112] | `lesueur2011race` | Le Sueur, E., & Heiser, G. (2011). Slow Down or Sleep, That Is the Question. USENIX ATC 2011, pp. 295-308. | `hearth-fusion/src/mesh/voi.rs, rescue_power_therm.py, installer_tui_compositor.py` |
| [113] | `carroll2010power` | Carroll, A., & Heiser, G. (2010). An Analysis of Power Consumption in a Smartphone. USENIX ATC 2010, pp. 271-284. | `rescue_power_therm.py, proc_inspect.py, setup_platform.py` |
| [114] | `miyoshi2002cps` | Miyoshi, A., Lefurgy, C., Van Hensbergen, E., Rajamony, R., & Rajkumar, R. (2002). Critical Power Slope: Understanding the Runtime Effects of Frequency Scaling. 16th ACM International Conference on Supercomputing (ICS 2002), pp. 35-44. | `rescue_power_therm.py, setup_platform.py` |
| [115] | `skadron2004hotspot` | Skadron, K., Stan, M. R., Sankaranarayanan, K., Huang, W., Velusamy, S., & Tarjan, D. (2004). Temperature-Aware Microarchitecture: Modeling and Implementation (HotSpot). ACM TACO, 1(1), 94-125. | `rescue_power_therm.py (H10b PID governor)` |
| [116] | `waldmann2014liion` | Waldmann, T. A., Wilka, M. D., Kasper, M., Fleischhammer, M., & Wohlfahrt-Mehrens, M. (2014). Temperature dependent ageing mechanisms in Lithium-ion batteries | `rescue_power_therm.py (42/45 C battery cap)` |
| [117] | `birkl2017degradation` | Birkl, C. R., Roberts, M. R., McTurk, E., Bruce, P. G., & Howey, D. A. (2017). Degradation diagnostics for lithium ion cells. Journal of Power Sources, 341, 373-386. | `rescue_power_therm.py (15% SoC auto-checkpoint)` |
| [118] | `howard1966voi` | Howard, R. A. (1966). Information Value Theory. IEEE Trans. SSC, 2(1):22-26. | `hearth-fusion/src/mesh/voi.rs, hearthprobe_deep.py` |
| [119] | `krause2009voi` | Krause, A., & Guestrin, C. (2009). Optimal Value of Information in Graphical Models. JAIR, 35:557-591. | `hearth-fusion/src/mesh/voi.rs, hearthprobe_deep.py` |

## Usable Security, NLG & Terminal UI

| # | Key | Citation | Implementing Modules |
| :---: | :--- | :--- | :--- |
| [120] | `miller2019explain` | Miller, T. (2019). Explanation in Artificial Intelligence: Insights from the Social Sciences. Artificial Intelligence, 267, 1-38. | `hearthshell_nlg.py, proc_inspect_rules.py, hearthprobe_explain.py` |
| [121] | `reiter2000nlg` | Reiter, E., & Dale, R. (2000). Building Natural Language Generation Systems. Cambridge University Press. | `hearthshell_nlg.py, proc_inspect_rules.py, hearthprobe_explain.py` |
| [122] | `sunshine2009crying` | Sunshine, J., Egelman, S., Almuhimedi, H., Atri, N., & Cranor, L. F. (2009). Crying Wolf: An Empirical Study of SSL Warning Effectiveness. 18th USENIX Security Symposium, pp. 399-416. | `proc_inspect_rules.py, hearthprobe_deep_rules.py, desktop_widgets.py` |
| [123] | `herley2009rational` | Herley, C. (2009). So Long, and No Thanks for the Externalities: The Rational Rejection of Security Advice by Users. ACM NSPW 2009, pp. 133-144. | `proc_inspect.py, quiet_shield defaults, hearth-wall` |
| [124] | `akhawe2013alice` | Akhawe, D., & Felt, A. P. (2013). Alice in Warningland: A Large-Scale Field Study of Browser Security Warning Effectiveness. 22nd USENIX Security Symposium, pp. 257-272. | `bash_drawer.py, installer_tui_wm.py, desktop_review.py` |
| [125] | `bayer1973dither` | Bayer, B. E. (1973). An Optimum Method for Two-Level Rendition of Continuous-Tone Pictures. IEEE ICC, pp. 26.11-26.15. | `installer_tui_luna.py (T2 4x4 dithering)` |
| [126] | `porter1984compositing` | Porter, T., & Duff, T. (1984). Compositing Digital Images. ACM SIGGRAPH, 18(3):253-259. | `installer_tui_compositor.py (SrcOver shadows)` |

## Standards, RFCs & Kernel Interfaces

| # | Key | Citation | Implementing Modules |
| :---: | :--- | :--- | :--- |
| [127] | `rfc793` | Postel, J. (1981). Transmission Control Protocol. IETF RFC 793 / RFC 9293 (2022). | `wall_xdp.bpf.c, hearth-wall` |
| [128] | `rfc1858` | Ziemba, G., Reed, D., & Traina, P. (1995). Security Considerations for IP Fragment Filtering. IETF RFC 1858. | `wall_xdp.bpf.c` |
| [129] | `rfc2606` | Eastlake, D., & Panitz, A. (1999). Reserved Top Level DNS Names. IETF RFC 2606. | `test fixtures & docs` |
| [130] | `rfc3629` | Yergeau, F. (2003). UTF-8, a transformation format of ISO 10646. IETF RFC 3629. | `hs_lex_core.c` |
| [131] | `rfc4231` | Nystrom, M. (2005). Identifiers and Test Vectors for HMAC-SHA-224/256/384/512. IETF RFC 4231. | `hearth-fusion/src/mesh/checkpoint.rs` |
| [132] | `rfc4302` | Kent, S. (2005). IP Authentication Header. IETF RFC 4302. | `wall_xdp.bpf.c` |
| [133] | `rfc5737` | Arkko, J., Cotton, M., & Vegoda, L. (2010). IPv4 Address Blocks Reserved for Documentation. IETF RFC 5737. | `test fixtures & docs` |
| [134] | `rfc6980` | Gont, F. (2013). Security Implications of IPv6 Fragmentation with Neighbor Discovery. IETF RFC 6980. | `wall_xdp.bpf.c` |
| [135] | `rfc7112` | Gont, F., Manral, V., & Bonica, R. (2014). Implications of Oversized IPv6 Header Chains. IETF RFC 7112. | `wall_xdp.bpf.c` |
| [136] | `rfc8032` | Josefsson, S., & Liusvaara, I. (2017). Edwards-Curve Digital Signature Algorithm (EdDSA). IETF RFC 8032. | `authority_gate.py, deception_decoys.py, hearth-trust` |
| [137] | `rfc8259` | Bray, T. (2017). The JavaScript Object Notation (JSON) Data Interchange Format. IETF RFC 8259. | `installer_tui_session.py, audit_mcp.py` |
| [138] | `rfc8878` | Collet, Y., & Kucherawy, M. (2021). Zstandard Compression and the application/zstd Media Type. IETF RFC 8878. | `hearth-probe/src/codecs.rs` |
| [139] | `tcgtpm20` | Trusted Computing Group (2019-2024). TPM 2.0 Library Specification, Rev. 01.59 (ISO/IEC 11889). | `hearth-tpm-attest, tpm2_lsk.py` |
| [140] | `luks2spec` | Broz, M. (2018-2024). LUKS2 On-Disk Format Specification. cryptsetup / Linux dm-crypt. | `hearth-rawfs/src/luks.rs` |
| [141] | `jedec218b` | JEDEC Solid State Technology Association. JESD218B: SSD Requirements and Endurance Test Method. | `rescue_power_therm.py` |
| [142] | `nvme20` | NVM Express, Inc. NVM Express Base Specification 2.0 (HCTM and SMART Log Page 0x02). | `rescue_power_therm.py` |
| [143] | `ecma48` | Ecma International (1991). ECMA-48 (ISO/IEC 6429, 5th ed.): Control Functions for Coded Character Sets. | `hs_lex_core.c, installer_tui_term.py` |
| [144] | `wcag22` | W3C (2023). Web Content Accessibility Guidelines (WCAG) 2.2, SC 1.4.3 Contrast (Minimum). | `installer_tui_luna.py, desktop_themes.py` |
| [145] | `linuxringbuf` | Linux Kernel Documentation. eBPF Ring Buffer (BPF_RB_NO_WAKEUP, BPF_RB_FORCE_WAKEUP), kernel/bpf/ringbuf.c. | `sensor.bpf.c, hearth-bpf` |
| [146] | `mitreattack` | MITRE Corporation. ATT&CK Enterprise Matrix for Linux (v15). | `hearthprobe_explain.py, proc_inspect_rules.py, rescue_pipeline.py` |

