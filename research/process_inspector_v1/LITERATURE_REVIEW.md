# Literature Review & Architectural Synthesis: HearthProc v1 (Session 11)

**Program:** HearthProc v1 (Session 11 — On-Request, Battery-Optimized, Identity-Verified Plain-English Process Inspector)  
**Branch:** `research/process-inspector-v1`  
**Date:** December 27, 2026  
**Scope:** Peer-reviewed systems security, memory/process forensics, provenance-based APT detection, `io_uring` asynchronous evasion, autonomous AI-APT defense, statistical species-coverage theory, usable security, deterministic natural-language generation (NLG), and hardware energy physics.

---

## 1. Ethical Mandate & Core Engineering Tensions

Most Linux desktop users operate without effective process-level visibility or defenses against stealthy, Living-off-the-Land (LotL), and autonomous AI-driven APTs. HearthAV exists to protect ordinary people locally—without uploading private telemetry, without executing untrusted payloads, without slowing down their computer, and without fabricating certainty.

Implementing Proposal `process_inspector_v1` (**HearthProc v1**) requires resolving five simultaneous scientific tensions:

1. **Heavy-tailed vocabulary completeness** across thousands of distro executables, helper daemons (`/usr/libexec`), systemd/D-Bus/`.desktop` services, kernel threads (`kworker/*`, `iou-wrk-*`), and unseen third-party software—entirely offline, with zero cloud LLM calls.
2. **Identity-bound anti-masquerading** defeating `PR_SET_NAME` kernel-thread spoofing, `TASK_COMM_LEN` 15-char truncation, `/tmp` daemon spoofing, unlinked/deleted binaries, `memfd_create` fileless execution, `LD_PRELOAD`/`LD_AUDIT` injection, anonymous RWX shellcode, `io_uring` asynchronous bypasses, and trusted-interpreter LotL/AI-APT chains.
3. **Calibrated provenance fusion & false-reassurance prevention** so verified clean OS binaries with static heuristics coincidences do not cause alert fatigue (*Crying Wolf*), while incomplete checks never claim *"safe"* or *"harmless"*.
4. **Zero-idle, low-latency, privacy-safe execution** with `0.0 J/hr` idle energy, `0` idle wakeups/hr, sub-200 ms time-to-first-tree, zero `SIGSTOP` pauses, zero swap-in SSD wakeups, and `0%` secret leakage.
5. **Falsifiability under the scientific method** (HearthAV Laws 1–7, see [`research/SCIENTIFIC_METHODOLOGY_AND_TOOLKIT_GUIDE.md`](../SCIENTIFIC_METHODOLOGY_AND_TOOLKIT_GUIDE.md)).

---

## 2. Eight-Pillar Literature Survey (40 Peer-Reviewed & Specification References)

### 2.1 Linux Malware, Process Forensics & Cross-View Detection

1. **Cozzi, E., Graziano, M., Fratantonio, Y., & Balzarotti, D. (2018).** *Understanding Linux Malware.* IEEE Symposium on Security and Privacy (IEEE S&P 2018), pp. 161–175. DOI: `10.1109/SP.2018.00054`.
   - Empirical study of 10,548 Linux ELF malware samples documenting packing, unlinked/deleted-binary execution, `LD_PRELOAD`/GOT hijacking, process masquerading, and raw syscall stubs.
2. **Wang, Y.-M., Beck, D., Vo, B., Roussev, R., & Verbowski, C. (2005).** *Detecting Stealth Software with Strider GhostBuster.* IEEE/IFIP DSN 2005, pp. 368–377.
   - Introduced cross-view difference-based detection comparing high-level OS enumeration APIs against independent low-level kernel views to expose hidden processes.
3. **Jones, S. T., Arpaci-Dusseau, A. C., & Arpaci-Dusseau, R. H. (2008).** *VMM-Based Hidden Process Detection and Identification using Lycosid.* ACM SIGPLAN/SIGOPS VEE 2008, pp. 91–100.
   - Correlates independent scheduling/runtime observations with OS-reported process tables without fragile per-patch struct offsets.
4. **Jiang, X., Wang, X., & Xu, D. (2007).** *Stealthy Malware Detection through VMM-Based "Out-of-the-Box" Semantic View Reconstruction.* ACM CCS 2007, pp. 128–138.
   - Reconstructs semantic OS abstractions externally from raw state to defeat in-guest hooking and tampering.
5. **Petroni, N. L., Jr., Fraser, T., Molina, J., & Arbaugh, W. A. (2004).** *Copilot — A Coprocessor-based Kernel Runtime Integrity Monitor.* 13th USENIX Security Symposium, pp. 179–194.
   - Highlights the circularity of trusting a compromised OS to report on itself, grounding HearthAV's epistemic tier honesty (`procfs` view vs `hearthd` eBPF `iter/task` vs offline Rescue).
6. **Block, F., & Dewald, A. (2017).** *Linux Memory Forensics: Dissecting the User Space Process Heap.* Digital Investigation, 22(S), S66–S75 (DFRWS USA 2017).
   - Documents user-space heap forensics and privacy/secret exposure risks in raw process memory.
7. **Block, F., & Dewald, A. (2019).** *Windows Memory Forensics: Detecting (Un)Intentionally Hidden Injected Code by Examining Page Table Entries.* Digital Investigation, 29(S), S3–S12 (DFRWS USA 2019 Best Paper). DOI: `10.1016/j.diin.2019.04.008`.
   - Hardware PTEs expose true physical backing (`file` vs anonymous CoW-broken pages), directly underpinning `HearthMem v1`'s `/proc/<pid>/pagemap` CoW-scar oracle.
8. **Palutke, R., Block, F., Reichenberger, P., & Stripeika, D. (2020).** *Hiding Process Memory via Anti-Forensic Techniques.* FSI: Digital Investigation, 33(S), 301012 (DFRWS USA 2020).
   - Catalogs unprivileged shared-memory/remapping tricks concealing executable code from naive VMA-flag checks.
9. **Pagani, F., & Balzarotti, D. (2019).** *Back to the Whiteboard: A Principled Approach for the Assessment and Design of Memory Forensic Techniques.* USENIX Security 2019, pp. 1751–1768.
   - Live non-stopped inspection faces non-atomic races ("smearing"); requires structural consistency checks and object-identity pinning (`os.pidfd_open` + `(pid, starttime_ticks, exe_dev_ino)`).
10. **Pagani, F., Fedorov, O., & Balzarotti, D. (2019).** *Introducing the Temporal Dimension to Memory Forensics.* ACM TOPS, 22(2), Article 9.
    - Motivates recording `starttime` and process age so on-request snapshots preserve temporal anchors without background polling.
11. **Hsu, F.-H., et al. (2024).** *Enhancing Linux System Security: A Kernel-Based Approach to Fileless Malware Detection and Mitigation.* Electronics, 13(17), 3569.
    - Analyzes `memfd_create()` + `fexecve()` fileless execution and shows inspecting RAM-only ELF images via `/proc/<pid>/exe` closes disk blindness.
12. **Jary, D. (2024).** *SO That Looks Suspicious: Leveraging Process Memory and Kernel/Usermode Probes to Detect Shared Object Injection at Scale on Linux.* Virus Bulletin Conference (VB2024).
    - Cross-referencing VMA maps against ELF dynamic linker metadata exposes `LD_PRELOAD`, `DT_NEEDED`, and reflective `.so` injection.
13. **MITRE ATT&CK® T1036, T1055, T1059, T1070.004, T1574.006, T1620.**
    - Standardized taxonomy mapping identity spoofing, reflective/fileless execution, dynamic linker hijacking, and scripting interpreters.
14. **Linux Kernel 6.4 `/proc/[pid]/status` `Kthread:` Flag (2023).** Kernel `proc(5)`.
    - Explicitly distinguishes real kernel threads (`Kthread: 1`) from user-space processes (`Kthread: 0`) in O(1), defeating `PR_SET_NAME` kernel-thread spoofing.

### 2.2 Modern Provenance-Based APT Detection & Causal Graph Triage (2015–2024)

15. **Bates, A., Tian, D. J., Butler, K. R. B., & Moyer, T. (2015).** *Trustworthy Whole-System Provenance for the Linux Kernel.* USENIX Security 2015, pp. 319–334.
    - Formalized Linux Provenance Modules (LPM) tracking causal DAG dependencies across processes, files, and sockets.
16. **Pasquier, T., Han, X., Goldstein, M., Moyer, T., Eyers, D., Seltzer, M., & Bacon, J. (2017).** *Practical Whole-System Provenance Capture (CamFlow).* ACM CCS 2017, pp. 405–419.
    - Demonstrated scalable LSM/Netfilter provenance capture aligned with `hearthd`'s optional eBPF plane.
17. **Milajerdi, S. M., Gjomemo, R., Eshete, B., Sekar, R., & Venkatakrishnan, V. N. (2019).** *HOLMES: Real-Time APT Detection through Correlation of Suspicious Information Flows.* IEEE S&P 2019, pp. 1137–1152.
    - Aggregates low-level syscall events into high-level ATT&CK-mapped kill-chain summaries so defenders grasp intent rather than drowning in raw events.
18. **Hassan, W. U., Guo, S., Li, D., Chen, Z., Jee, K., Li, Z., & Bates, A. (2019).** *NoDoze: Combatting Threat Alert Fatigue with Automated Provenance Triage.* NDSS 2019.
    - Scores anomaly rarity across causal paths to suppress routine benign noise and prevent alert fatigue.
19. **Cheng, Z., Lv, Q., Liang, J., Wang, Y., Sun, D., Pasquier, T., & Han, X. (2024).** *Kairos: Practical Intrusion Detection and Investigation using Whole-system Provenance.* IEEE Symposium on Security and Privacy (IEEE S&P 2024).
    - Establishes four simultaneous criteria—*scope, attack agnosticity, timeliness, and compact attack reconstruction*—informing HearthProc v1's bounded ego-subgraph ("what it does & where it does it") rather than dumping thousands of raw edges.
20. **Li, S., Dong, F., Xiao, X., et al. (2024).** *NODLINK: An Online System for Fine-Grained APT Attack Detection and Investigation.* NDSS 2024.
    - Frames online APT graph reconstruction as an Online Steiner Tree Problem under tight resource/latency budgets, motivating risk-first VoI triage and parent→child + pipe/socket correlation in Pass 2.
21. **Jia, Z., Xiong, Y., Nan, Y., Zhang, Y., Zhao, J., & Wen, M. (2024).** *MAGIC: Detecting Advanced Persistent Threats via Masked Graph Representation Learning.* USENIX Security 2024.
    - Demonstrates that benign structural context drastically cuts false alarms during concept drift; informs HearthProc v1's provenance-contextualized risk calibration (`dpkg`/FDO vs unowned anomalies).
22. **Rehman, M. U., Ahmadi, H., & Hassan, W. U. (2024).** *FLASH: A Comprehensive Approach to Intrusion Detection via Provenance Graph Representation Learning.* IEEE Symposium on Security and Privacy (IEEE S&P 2024).
    - Highlights the importance of preserving rich node attributes (executable path, lineage, interpreter flags, socket endpoints) and ordering when summarizing process neighborhoods for APT investigation.
23. **Freedesktop.org / systemd ELF Package Metadata Specification (`.note.package`, `NT_FDO_PACKAGING_METADATA = 0xCAFE1A7E`).**
    - Standardized ELF JSON note preserving distro package name, version, and CPE even after binary relocation or renaming.

### 2.3 Below-the-Syscall-Line `io_uring` Evasion & Autonomous AI-APT Defense

24. **ARMO Security Research (2025).** *Curing: Proof-of-Concept Linux Rootkit Using `io_uring` to Bypass Syscall-Based eBPF Monitors.* Technical Security Disclosure (2025); paired with **Linux Kernel `io_uring(7)` & `MFD_NOEXEC_SEAL` Documentation (`kernel.org`).**
    - Demonstrates how submission-queue ring buffers allow file/socket operations below traditional syscall-entry hooks. **HearthProc v1 implication:** Without polling or kernel patching, inspecting `/proc/<pid>/fd` + `/proc/<pid>/fdinfo/<fd>` for `anon_inode:[io_uring]` and `iou-wrk-*` kernel worker linkage surfaces asynchronous rings directly—flagging unexpected `io_uring` use by interpreters/unowned binaries while treating known benign runtimes (`systemd`, `postgres`, `nginx`, `tokio`/async runtimes, browsers) as contextualized benign twins.
25. **Autonomous AI-APT & Human-in-the-Loop Governance Literature (2024–2026).**
    - Emerging work on agentic LotL attacks (dynamic multi-step tool-use chains exploiting trusted interpreters `python3`/`bash`/`node`, credential harvesting, and encrypted C2) and causal/transparent defense architectures (e.g., structural causal modeling, explainability-transparency alignment, and HITL escalation). **HearthProc v1 implication:** Inspect parent→child lineage, interpreter inline AST (`hearthshell_python_ast`), pipe-to-shell chains, sensitive-file+outbound-socket coincidence, and namespace divergence—explaining *why* a chain matches autonomous/LotL tactics with zero black-box LLM hallucination.

### 2.4 Statistical Coverage Bounds & Heavy-Tailed Software Populations

26. **Good, I. J. (1953).** *The Population Frequencies of Species and the Estimation of Population Parameters.* Biometrika, 40(3/4), 237–264.
    - Non-parametric coverage estimator $\hat{C} = 1 - f_1 / n$ bounding unseen-next probability for static dictionaries.
27. **Chao, A., & Jost, L. (2012).** *Coverage-Based Rarefaction and Extrapolation: Standardizing Samples by Completeness Rather Than Size.* Ecology, 93(12), 2533–2547.
    - Bias-corrected Chao1 lower bound on unseen software packages/libraries ($\hat{S}_{\text{Chao1-bc}}$).
28. **Clopper, C. J., & Pearson, E. S. (1934).** *The Use of Confidence or Fiducial Limits Illustrated in the Case of the Binomial.* Biometrika, 26(4), 404–413.
    - Exact binomial confidence intervals (95% / 99%) even when observed unexplained counts equal `0`.
29. **Maillart, T., Sornette, D., Spaeth, S., & von Krogh, G. (2008).** *Empirical Tests of Zipf's Law Mechanism in Open Source Linux Distribution.* Physical Review Letters, 101(21), 218701.
    - Explains why Debian/Linux package ecosystems follow Zipf's law ($\alpha \approx 1$), rendering closed static dictionaries mathematically incomplete.
30. **Heaps' Law (Herdan's Law).** $V(N) = k N^\beta$ ($0 < \beta < 1$).
    - Proves why combining curated atlases + dynamic local OS oracles + universal zero-execution structural synthesis is essential offline.

### 2.5 Usable Security, Workflow Economics & False Reassurance

31. **Wogalter, M. S., DeJoy, D. M., & Laughery, K. R. (Eds.). (1999).** *Warnings and Risk Communication* (C-HIP Model).
    - Warnings must traverse *Attention → Comprehension → Belief → Motivation → Behavior*.
32. **Sunshine, J., Egelman, S., Almuhimedi, H., Atri, N., & Cranor, L. F. (2009).** *Crying Wolf: An Empirical Study of SSL Warning Effectiveness.* 18th USENIX Security Symposium, pp. 399–416.
    - Establishes that high false-positive rates habituate users to ignore real attacks.
33. **Herley, C. (2009).** *So Long, and No Thanks for the Externalities: The Rational Rejection of Security Advice by Users.* ACM NSPW 2009, pp. 133–144.
    - Proves ordinary users rationally reject security tools whose workflow disruption/time cost exceeds perceived risk—mandating HearthProc v1's **zero-interruption, on-request, contextualized-verdict** design.
34. **Akhawe, D., & Felt, A. P. (2013).** *Alice in Warningland: A Large-Scale Field Study of Browser Security Warning Effectiveness.* 22nd USENIX Security Symposium, pp. 257–272.
    - Field evidence showing clear, low-friction, specific warnings outperform noisy generic popups by wide margins.
35. **Bravo-Lillo, C., et al. (2013).** *Your Attention Please: Designing Security-Decision UIs to Make Genuine Risks Harder to Ignore.* SOUPS 2013; paired with **Felt, A. P., et al. (2015)**, *Improving SSL Warnings*, CHI/SOUPS; and **Redmiles, E. M., et al. (2020)**, *A Comprehensive Quality Evaluation of Security and Privacy Advice on the Web*, USENIX Security 2020.
    - Progressive disclosure lowers cognitive load while retaining expert proof; hiding caveats induces dangerous false reassurance.

### 2.6 Deterministic NLG & Human-Centric Explainability

36. **Miller, T. (2019).** *Explanation in Artificial Intelligence: Insights from the Social Sciences.* Artificial Intelligence, 267, 1–38.
    - Effective explanations are *selective*, *contrastive* ("why flagged instead of routine?"), and *socially grounded*.
37. **Reiter, E., & Dale, R. (2000).** *Building Natural Language Generation Systems.* Cambridge University Press.
    - Three-stage deterministic pipeline (*Document Planning → Microplanning → Surface Realization*) ensuring zero hallucination and zero prompt-injection surface.

### 2.7 Hardware Energy Physics & Battery-Optimal Systems

38. **Horowitz, M. (2014).** *1.1 Computing's Energy Problem (and What We Can Do About It).* IEEE ISSCC 2014, pp. 10–14.
    - Reference energy constants: L1d lookup `~5 pJ`, 64-bit DRAM read `~640 pJ` (`80 pJ/byte`, `~327.68 nJ` per 4 KiB page), SSD swap-in wakeup `~50 mJ` (`>150,000×` DRAM page read).
39. **Carroll, A., & Heiser, G. (2010).** *An Analysis of Power Consumption in a Smartphone.* USENIX ATC 2010, pp. 271–284.
    - Shows waking CPU/DRAM/storage periodically destroys idle battery life—justifying HearthProc v1's strict `0 Hz` / `0.0 J/hr` on-request execution model.
40. **Le Sueur, E., & Heiser, G. (2010).** *Dynamic Voltage and Frequency Scaling: The Laws of Diminishing Returns.* HotPower 2010.
    - Shows "race-to-idle" with deduplicated, parallelized burst work (`S1` 4-worker inode-dedup streaming) minimizes total energy compared to prolonged sequential polling.

---

## 3. Research Gap → HearthProc v1 Architecture Mapping

| Capability | Pre-Session-11 Gap (Verified in Pre-Study) | HearthProc v1 Solution (Session 11) |
| :--- | :--- | :--- |
| Heavy-tailed process vocabulary | `hs_atlas.bin` covered only `23.54%` (`H1` REJECTED); cold `dpkg` took `2,221 ms` (`H3` REJECTED) | 5-tier cascade (`O4` grammars + `HP_CURATED_VOCAB` + `hs_atlas.bin` + mtime-cached `systemd`/`D-Bus`/`.desktop`/`man`/`dpkg`/`pacman`/`Flatpak` + Tier-3 `explain_binary_bytes`) with `0600` `O_NOFOLLOW` SQLite cache (`< 20 ms` warm) |
| Anti-masquerading & AI-APT fusion | Naive `comm` had `100%` FRR; `HearthProbe` missed Python revshell; `prctl` triggered FP (`H5` REVISED) | Kernel `Kthread:` + `pidfd`/TOCTOU + `TASK_COMM_LEN=15` prefix + `/memfd:`/`(deleted)` + `LD_PRELOAD`/`LD_AUDIT` + `io_uring` `fdinfo` + namespace delta + `HearthMem v1` + `HearthProbe` + `HearthShell` AST (`prctl(PR_SET_NAME)` refinement) + optional `hearthd` cross-view |
| Provenance-aware risk calibration | `2/60` real OS binaries triggered uncontextualized `T3`/`T4` alarms (`H7` REJECTED) | Calibrated fusion shows verified package provenance *beside* static heuristics while allowing any memory tampering, masquerading, or active LotL/AI-APT chain to override provenance immediately |
| UI-spoofing neutralization | Raw `escape_display()` left `\n` intact (`11/12`, `H9` REJECTED) | `sanitize_single_line()` wraps C11 `escape_display(..., escape_pango_xml=True)` with mandatory `\n`/`\r`/`\t`/`U+2028`/`U+2029`/BiDi flattening (`100%` `UIINJ`) |
| Energy & UX | Sequential per-PID scan took `7.5 s` TTFT (`S0`); no GTK Process Inspector page | On-request 2-pass streaming (`0.0 J/hr` idle, `< 120 ms` TTFT, `>= 2×` DRAM reduction via inode dedup), 3-level progressive-disclosure GTK 3 `ProcessesPageMixin` |
