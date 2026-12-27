# Literature Review & Architectural Synthesis: On-Request Plain-English Process Inspection for HearthAV

**Program:** HearthProc v1 (Pre-Session 9 Scientific Feasibility Study)  
**Date:** December 27, 2026  
**Scope:** Peer-reviewed systems security, memory/process forensics, whole-system provenance, statistical species-coverage theory, usable security, deterministic natural-language generation (NLG), and hardware energy physics applicable to an **on-request, zero-idle-cost, deeply scanned, plain-English, falsifiable Linux Process Inspector** integrated with HearthAV.

---

## 1. Ethical Mandate & Engineering Problem Statement

HearthAV protects ordinary people and defenders on Linux without uploading user data, running untrusted code, or assuming kernel-level omnipotence. Adding an **on-request Process Inspector** raises four simultaneous scientific challenges that naive tools (`ps`, `top`, `htop`, or LLM-wrapped task managers) fail to solve:

1. **The Vocabulary Completeness Problem:** A typical Debian/Pop!_OS/Ubuntu desktop ships thousands of executables across `/usr/bin`, `/usr/sbin`, `/usr/libexec`, `/usr/lib/*`, systemd units, D-Bus services, `.desktop` applications, and parameterized Linux kernel threads (`kworker/*`, `irq/*`, `jbd2/*`). A static hand-curated dictionary (like HearthShell's current 2,171-command `hs_atlas.bin`) cannot keep pace with heavy-tailed distro package ecosystems, yet calling a cloud LLM leaks private process metadata and introduces hallucination and prompt-injection surfaces.
2. **The Anti-Masquerading & Identity-Binding Problem:** Explaining a process from its `comm` string or `argv[0]` is actively harmful: attackers spoof `kworker`, `systemd-journald`, or run malicious payloads inside trusted interpreters (`python3`, `bash`, `node`). Any explanation must bind to kernel-resolved identity (`/proc/<pid>/exe`, `Kthread:` status, `pidfd`, `(pid, starttime, dev, ino)`, `dpkg`/FDO provenance) and deep threat inspection (`HearthMem v1`, `HearthProbe v4/v5`, `HearthShell`).
3. **The False Reassurance Paradox:** Usable security research shows that presenting a confident plain-English label like *"Python 3 interpreter — harmless"* without stating *what was checked*, *what was NOT checked*, and *what the process actually does and where* induces dangerous false reassurance.
4. **The Latency, Energy, and Privacy Budget:** Users click "Inspect Processes" expecting near-instant feedback on 200–350 live processes with **0 J/hr idle overhead**, zero `SIGSTOP` pauses, zero swap-in SSD wakeups, and zero leakage of credentials embedded in `cmdline` or `environ`.

---

## 2. Six-Pillar Literature Survey (27 Verified References)

### 2.1 Linux Malware, Process Forensics & Cross-View Detection

1. **Cozzi, E., Graziano, M., Fratantonio, Y., & Balzarotti, D. (2018).** *Understanding Linux Malware.* IEEE Symposium on Security and Privacy (IEEE S&P 2018), pp. 161–175. DOI: `10.1109/SP.2018.00054`.
   - **Finding:** Empirical study of 10,548 Linux ELF malware samples documented widespread packing, unlinked/deleted-binary execution, `LD_PRELOAD`/GOT hijacking, process masquerading, and raw syscall stubs.
   - **HearthAV Implication:** Process inspection cannot rely on on-disk path lookup alone; it must inspect `/proc/<pid>/exe` (even when unlinked `(deleted)` or `memfd:`), mapped shared libraries, and `HearthMem v1` CoW-scar/memory indicators.
2. **Wang, Y.-M., Beck, D., Vo, B., Roussev, R., & Verbowski, C. (2005).** *Detecting Stealth Software with Strider GhostBuster.* IEEE/IFIP International Conference on Dependable Systems and Networks (DSN 2005), pp. 368–377 (MSR-TR-2004-127).
   - **Finding:** Introduced **cross-view difference-based detection**, comparing high-level OS enumeration APIs against independent low-level kernel/raw structures to catch hidden processes and files ("ghostware").
   - **HearthAV Implication:** On hosts with `hearthd` enabled, HearthAV already declares `iter/task` (`audit_tasks`, `hw_verify_task`) in `HearthAV/core/bpf/sock_kill.bpf.c`. Comparing `procfs` enumeration against `iter/task` gives HearthAV a genuine cross-view rootkit-visibility check.
3. **Jones, S. T., Arpaci-Dusseau, A. C., & Arpaci-Dusseau, R. H. (2008).** *VMM-Based Hidden Process Detection and Identification using Lycosid.* ACM SIGPLAN/SIGOPS VEE 2008, pp. 91–100.
   - **Finding:** Correlates independent scheduling/runtime observations with OS-reported process tables to detect hidden processes without fragile per-patch struct offsets.
   - **HearthAV Implication:** Even unprivileged monitors should explicitly report epistemic limits ("procfs view only — kernel-level rootkits cannot be ruled out without `hearthd` / offline Rescue"), never silently claiming completeness.
4. **Jiang, X., Wang, X., & Xu, D. (2007).** *Stealthy Malware Detection through VMM-Based "Out-of-the-Box" Semantic View Reconstruction.* ACM CCS 2007, pp. 128–138.
   - **Finding:** Reconstructs semantic OS abstractions externally from raw state to defeat in-guest hooking and tampering.
   - **HearthAV Implication:** Reinforces HearthAV's layered doctrine linking live `HearthProc` inspection with `hearthboot-guardian` / `hearth-crossview` offline verification.
5. **Petroni, N. L., Jr., Fraser, T., Molina, J., & Arbaugh, W. A. (2004).** *Copilot — A Coprocessor-based Kernel Runtime Integrity Monitor.* 13th USENIX Security Symposium, pp. 179–194.
   - **Finding:** Pioneered out-of-band integrity verification highlighting the fundamental circularity of trusting a compromised OS to report on itself.
   - **HearthAV Implication:** Establishes strict epistemic honesty: `E_procfs` alone has lower assurance than `E_procfs + E_ebpf_iter + E_dpkg_md5 + E_offline`.
6. **Block, F., & Dewald, A. (2017).** *Linux Memory Forensics: Dissecting the User Space Process Heap.* Digital Investigation, 22(S), S66–S75 (DFRWS USA 2017).
   - **Finding:** Demonstrates user-space heap forensics while documenting privacy/secret exposure risks in raw process memory.
   - **HearthAV Implication:** Reinforces strict secret redaction for both memory and `cmdline`/`environ` views.
7. **Block, F., & Dewald, A. (2019).** *Windows Memory Forensics: Detecting (Un)Intentionally Hidden Injected Code by Examining Page Table Entries.* Digital Investigation, 29(S), S3–S12 (DFRWS USA 2019 Best Paper). DOI: `10.1016/j.diin.2019.04.008`.
   - **Finding:** Hardware Page Table Entries expose true physical backing (`file` vs `anonymous` CoW-broken pages) even when VMA permissions appear clean (`r-xp`).
   - **HearthAV Implication:** Directly underpins `HearthMem v1`'s `/proc/<pid>/pagemap` bit-61 (`file=0`) CoW-scar oracle already shipped in `HearthAV/src/monitoring/mem_inspector.py`.
8. **Palutke, R., Block, F., Reichenberger, P., & Stripeika, D. (2020).** *Hiding Process Memory via Anti-Forensic Techniques.* FSI: Digital Investigation, 33(S), 301012 (DFRWS USA 2020).
   - **Finding:** Catalogs unprivileged shared-memory/remapping tricks concealing executable code from naive VMA-flag checks.
   - **HearthAV Implication:** Justifies pairing VMA topology parsing with `HearthMem v1` binary pagemap & `process_vm_readv` inspection.
9. **Pagani, F., & Balzarotti, D. (2019).** *Back to the Whiteboard: A Principled Approach for the Assessment and Design of Memory Forensic Techniques.* USENIX Security 2019, pp. 1751–1768.
   - **Finding:** Live non-stopped inspection faces non-atomic races ("smearing"); tools must validate structural consistency and pin object identity across reads.
   - **HearthAV Implication:** Mandatory `(pid, starttime_ticks, exe_dev_ino)` + `os.pidfd_open(pid)` pinning before and after reading any process's metadata, maps, or executable.
10. **Pagani, F., Fedorov, O., & Balzarotti, D. (2019).** *Introducing the Temporal Dimension to Memory Forensics.* ACM TOPS, 22(2), Article 9.
    - **Finding:** Point-in-time snapshots miss transient transitions unless compared across anchored temporal state.
    - **HearthAV Implication:** On-request snapshots should still record `starttime`, uptime age, and optional session delta versus the previous manual snapshot (without adding background polling).
11. **Hsu, F.-H., et al. (2024).** *Enhancing Linux System Security: A Kernel-Based Approach to Fileless Malware Detection and Mitigation.* Electronics, 13(17), 3569.
    - **Finding:** Demonstrates `memfd_create()` + `fexecve()` fileless execution and shows that inspecting RAM-only ELF images closes the disk-blindness gap.
    - **HearthAV Implication:** Explicitly handle `/memfd:*` in `/proc/<pid>/exe` by opening `/proc/<pid>/exe` directly read-only for `HearthProbe` scanning rather than rejecting non-filesystem paths.
12. **Jary, D. (2024).** *SO That Looks Suspicious: Leveraging Process Memory and Kernel/Usermode Probes to Detect Shared Object Injection at Scale on Linux.* Virus Bulletin Conference (VB2024).
    - **Finding:** Cross-referencing VMA maps against ELF dynamic linker metadata exposes `LD_PRELOAD`, `DT_NEEDED`, and reflective `.so` injection.
    - **HearthAV Implication:** Audit `/proc/<pid>/maps` for `.so` mappings outside trusted system/runtime prefixes (and check `LD_PRELOAD` without logging secret env values).
13. **MITRE ATT&CK® T1036 (Masquerading) & T1055 (Process Injection).** Specifically T1036.003 (*Rename System Utilities*), T1036.004 (*Masquerade Task or Service*), T1036.005 (*Match Legitimate Name or Location*), and T1059 (*Command and Scripting Interpreter*).
    - **HearthAV Implication:** Map every detected identity mismatch or LOLBin/interpreter anomaly to exact ATT&CK sub-techniques rather than vague "suspicious" labels.
14. **Linux Kernel 6.4 `/proc/[pid]/status` `Kthread:` Flag (2023).** Kernel documentation `proc(5)`.
    - **Finding:** Since Linux 6.4, the kernel explicitly reports `Kthread: 1` for genuine kernel threads and `Kthread: 0` for user-space processes/threads—eliminating heuristic guessing from empty `cmdline`.
    - **HearthAV Implication:** Defeats `PR_SET_NAME` kernel-thread masquerading (`kworker/u16:2`) in O(1) with zero privileges (verified live on this host kernel `7.2.15-76070215-generic`, which reports `Kthread: 0`).

### 2.2 Whole-System Provenance, Packaging Metadata & Behavioral Summarization

15. **Bates, A., Tian, D. J., Butler, K. R. B., & Moyer, T. (2015).** *Trustworthy Whole-System Provenance for the Linux Kernel.* USENIX Security 2015, pp. 319–334.
    - **Finding:** Formalized Linux Provenance Modules (LPM) tracking causal DAG dependencies across processes, files, and sockets with integrity guarantees.
    - **HearthAV Implication:** Models the expandable "what & where" view as a bounded local ego-subgraph: `parent -> process -> {children, cwd, open files, pipes -> peer PIDs, sockets -> endpoints}`.
16. **Pasquier, T., Han, X., Goldstein, M., Moyer, T., Eyers, D., Seltzer, M., & Bacon, J. (2017).** *Practical Whole-System Provenance Capture (CamFlow).* ACM CCS 2017, pp. 405–419.
    - **Finding:** Showed LSM/Netfilter-based provenance capture scales cleanly and remains maintainable in modern Linux/container environments.
    - **HearthAV Implication:** Aligns with `hearthd`'s optional eBPF LSM/sensor plane while keeping the on-request UI functional via `procfs` when `hearthd` is absent.
17. **Milajerdi, S. M., Gjomemo, R., Eshete, B., Sekar, R., & Venkatakrishnan, V. N. (2019).** *HOLMES: Real-Time APT Detection through Correlation of Suspicious Information Flows.* IEEE S&P 2019, pp. 1137–1152.
    - **Finding:** Aggregates low-level syscall events into high-level ATT&CK-mapped kill-chain summaries so analysts grasp intent rather than drowning in syscalls.
    - **HearthAV Implication:** Feeds directly into Zoom-0/Zoom-1 plain-English summarization and `HearthMesh v1` causal fusion (`HearthAV/src/monitoring/hearth_mesh.py`).
18. **Hassan, W. U., Guo, S., Li, D., Chen, Z., Jee, K., Li, Z., & Bates, A. (2019).** *NoDoze: Combatting Threat Alert Fatigue with Automated Provenance Triage.* NDSS 2019.
    - **Finding:** Scores anomaly rarity across causal paths to suppress routine benign noise and prevent alert fatigue.
    - **HearthAV Implication:** Distinguishes routine system/desktop behavior from anomalous deviations (e.g., `systemd-journald` spawned from `/tmp` or a shell holding an outbound socket).
19. **Freedesktop.org / systemd ELF Package Metadata Specification (`.note.package`, `NT_FDO_PACKAGING_METADATA = 0xCAFE1A7E`).**
    - **Finding:** Standardized JSON note inside ELF binaries recording distro package manager (`deb`/`rpm`), package name, exact version, architecture, and CPE—surviving binary rename/move/strip.
    - **HearthAV Implication:** Already parsed by `HearthAV/core/crates/hearth-provenance` and `hearthshell_binary_explain.py`, enabling provenance even when a binary is relocated or renamed.

### 2.3 Statistical Coverage Bounds & Heavy-Tailed Software Populations

20. **Good, I. J. (1953).** *The Population Frequencies of Species and the Estimation of Population Parameters.* Biometrika, 40(3/4), 237–264.
    - **Formula:** Non-parametric **Good-Turing sample coverage** estimator $\hat{C} = 1 - \frac{f_1}{n}$, where $f_1$ is the count of singletons (species observed once) and $n$ is total sample observations. Its complement $1 - \hat{C} = f_1 / n$ estimates the probability that the *next* encountered item belongs to a previously unseen type.
    - **HearthAV Implication:** Gives HearthAV a falsifiable, distribution-free bound on "how likely is an arbitrary process on a real Linux system to fall outside our curated static vocabulary?"—replacing marketing claims with empirical estimators.
21. **Chao, A., & Jost, L. (2012).** *Coverage-Based Rarefaction and Extrapolation: Standardizing Samples by Completeness Rather Than Size.* Ecology, 93(12), 2533–2547.
    - **Formula:** Integrates Good-Turing coverage with the **Chao1** lower bound on unseen species $\hat{S}_{\text{Chao1}} = S_{\text{obs}} + \frac{f_1^2}{2 f_2}$ (bias-corrected: $S_{\text{obs}} + \frac{f_1(f_1 - 1)}{2(f_2 + 1)}$ when $f_2 = 0$), allowing apples-to-apples comparison of coverage across heterogeneous ecosystems.
    - **HearthAV Implication:** Quantifies the *long tail* of Linux packages and shared libraries, mathematically proving why a purely static dictionary (`O0`) hits diminishing returns—and why **combining curated atlases + live OS package/unit/manpage oracles + deterministic structural binary synthesis** is required to drive the unexplained probability below $10^{-3}$.
22. **Clopper, C. J., & Pearson, E. S. (1934).** *The Use of Confidence or Fiducial Limits Illustrated in the Case of the Binomial.* Biometrika, 26(4), 404–413.
    - **Finding:** Exact binomial confidence intervals via Beta quantiles guarantee coverage probability $\ge 1 - \alpha$ even when observed failure counts are $0$ (Rule of Three limit $p_{\text{upper}} \approx 3/n$ at 95% confidence, exact $1 - (\alpha/2)^{1/n}$ two-sided or $1 - \alpha^{1/n}$ one-sided).
    - **HearthAV Implication:** Every coverage claim ("unexplained rate") in HearthAV reports exact 95% and 99% Clopper-Pearson upper bounds, preventing premature claims of "100% covered" from small test samples.
23. **Maillart, T., Sornette, D., Spaeth, S., & von Krogh, G. (2008).** *Empirical Tests of Zipf's Law Mechanism in Open Source Linux Distribution.* Physical Review Letters, 101(21), 218701.
    - **Finding:** Demonstrated empirically across multi-decade Debian evolution that open-source Linux packages satisfy Gibrat's law of proportional growth and converge to Zipf's law ($\alpha \approx 1$).
    - **HearthAV Implication:** Explains *structurally* why a curated vocabulary of ~2,000 binaries covers the head of everyday CLI commands well while missing the vast power-law tail of desktop/GUI/daemon/libexec binaries.
24. **Heaps' Law (Herdan's Law) — Vocabulary Growth.** $V(N) = k N^\beta$ ($0 < \beta < 1$).
    - **HearthAV Implication:** Shows that as Linux ecosystems grow, a *closed static dictionary* guarantees a nonzero unseen rate on freshly installed software, whereas a **dynamic local OS oracle + zero-exec binary capability synthesizer** achieves bounded, self-adapting completeness offline.

### 2.4 Usable Security, Warnings Science & False Reassurance

25. **Wogalter, M. S., DeJoy, D. M., & Laughery, K. R. (Eds.). (1999).** *Warnings and Risk Communication* (C-HIP Model: Communication-Human Information Processing).
    - **Framework:** Effective warnings must pass sequential bottlenecks: *Source → Channel → Attention → Comprehension → Belief → Attitudes → Motivation → Behavior*.
    - **HearthAV Implication:** Process explanations must use plain everyday English (passing *Comprehension*), cite verifiable local evidence (passing *Belief*), and surface exact user actions (passing *Motivation/Behavior*).
26. **Sunshine, J., Egelman, S., Almuhimedi, H., Atri, N., & Cranor, L. F. (2009).** *Crying Wolf: An Empirical Study of SSL Warning Effectiveness.* 18th USENIX Security Symposium, pp. 399–416.
    - **Finding:** High false-positive rates habituate users to ignore real warnings.
    - **HearthAV Implication:** Minimal-pair benign twins (`0%` FPR on clean system binaries, `libffi`, `/bin/sh -> dash`, legitimate threads) are mandatory acceptance gates.
27. **Bravo-Lillo, C., Komanduri, S., Cranor, L. F., Reeder, R. W., Sleeper, M., Downs, J., & Schechter, S. (2013).** *Your Attention Please: Designing Security-Decision UIs to Make Genuine Risks Harder to Ignore.* SOUPS 2013; paired with **Felt, A. P., et al. (2015)**, *Improving SSL Warnings: Comprehension and Adherence*, CHI/SOUPS; and **Redmiles, E. M., Warford, N., Jayanti, A., Koneru, A., Kross, S., Morales, M., Stevens, R., & Mazurek, M. L. (2020)**, *A Comprehensive Quality Evaluation of Security and Privacy Advice on the Web*, USENIX Security 2020.
    - **Finding:** Progressive disclosure lowers cognitive load while retaining expert depth—*but* hiding caveats or using reassuring badges ("All Clear" / "Safe") on limited checks creates **false reassurance**. Users also struggle to prioritize when tools dump flat technical lists instead of highlighting top actionable risks.
    - **HearthAV Implication:** Enforce `hearthshell_actionable.FORBIDDEN_REASSURANCE_PHRASES` across process explanations; show risk-sorted summaries at Zoom-0, spatial "what & where" at Zoom-1, and cryptographic/memory/ELF proof trees at Zoom-2.

### 2.5 Deterministic NLG & Human-Centric Explainability

28. **Miller, T. (2019).** *Explanation in Artificial Intelligence: Insights from the Social Sciences.* Artificial Intelligence, 267, 1–38.
    - **Finding:** Humans prefer **selective** (top 1–3 causal factors), **contrastive** (*"why flagged instead of routine?"*), and **socially grounded** explanations over exhaustive feature dumps.
    - **HearthAV Implication:** Every process row prioritizes concise contrastive phrasing (e.g., *"Claims to be a kernel worker thread, but runs a user-space binary from `/tmp`"*).
29. **Reiter, E., & Dale, R. (2000).** *Building Natural Language Generation Systems.* Cambridge University Press.
    - **Framework:** Three-stage deterministic pipeline: *Document Planning → Microplanning (aggregation, lexicalization, referring expressions) → Surface Realization*.
    - **HearthAV Implication:** Directly matches HearthAV's zero-hallucination, zero-prompt-injection `HearthAV/src/hearthshell/hearthshell_nlg.py`, guaranteeing determinism and safe C11 Pango/XML display escaping.

### 2.6 Hardware Energy Physics & On-Request Scanning

30. **Horowitz, M. (2014).** *1.1 Computing's Energy Problem (and What We Can Do About It).* IEEE ISSCC 2014, pp. 10–14.
    - **Constants (used across HearthMem v1, HearthImmune ML v2, HearthWall v2, and HearthMesh v1):**
      - 64-bit L1d SRAM lookup: `~5 pJ`
      - 64-bit off-chip DRAM read: `~640 pJ` (`80 pJ/byte`, `~327.68 nJ` per 4 KiB page)
      - SSD/NVMe swap-in page fault wakeup: `~50 mJ` (`>150,000×` DRAM page read)
    - **HearthAV Implication:** Because this Process Inspector runs **strictly on user request** (0.0 J/hr idle energy), the key efficiency levers during a snapshot are (a) **inode/SHA-256 deduplication** across identical multi-process executables (e.g., 35 Chromium or 12 Firefox workers), (b) **resident-only `pagemap` gating** (0 swap-ins), and (c) **risk-prioritized two-pass streaming** (fast `procfs` tree first, deep binary/memory scans asynchronously).

---

## 3. Synthesis: Mapping Literature Gaps to HearthAV's Live Capabilities

| Capability Needed | Existing Live HearthAV Asset | Verified Gap Addressed by This Study |
| :--- | :--- | :--- |
| Static CLI vocabulary | `hs_atlas.bin` (`2,171` cmds, `3,705` flags, `358` caps, C11 `mmap`, `446 KiB`) | Built for shell commands, *not* `/usr/libexec`, systemd daemons, GUI apps, or kernel threads |
| Local manpage & `dpkg` oracle | `hearthshell_atlas.parse_manpage_bytes`, `hearthshell_local_context.py`, `hearth-provenance` (Rust) | Not yet wired into a unified process-table vocabulary cascade with systemd/D-Bus/desktop metadata |
| Live memory & deleted/`memfd` ELF scan | `mem_inspector.py` (`HearthMem v1`, CoW-scar, `process_vm_readv`, JIT discriminator) | Runs as background alert triage, *not* an interactive expandable per-process inspector |
| Static binary capability explanation | `hearthshell_binary_explain.py` (`explain_binary_bytes`), `hearthprobe.py` (Stages 0–4B) | Needs zero-execution capability synthesis for unseen binaries missed by OS metadata |
| Plain-English deterministic NLG | `hearthshell_nlg.py`, `hearthshell_lex.py` (`escape_display`), `hearthshell_actionable.py` | Needs process-domain grammar, jargon glossing, spatial "where" phrasing, and secret redaction |
| Cross-view rootkit check | `hearthd` eBPF `iter/task` (`sock_kill.bpf.c`) | Needs optional read-only snapshot bridge with explicit epistemic degradation when unprivileged |
| Desktop UI | `HearthAV/src/desktop_ui/desktop.py` (GTK 3, 9 nav pages, theme system) | No dedicated on-request "Processes" inspection view yet |

---

## 4. Next Steps: Empirical Falsification Experiments

To test these principles empirically rather than by intuition (HearthAV Laws 1–7), `research/proposals/process_inspector_v1/experiments/` executes five reproducible experiments on this Linux host (`Pop!_OS 22.04`, kernel `7.2.15-76070215-generic`):

1. **`exp1_corpus_coverage.py`**: Quantifies `O0..O5` oracle coverage, Good-Turing $\hat{C}$, Chao1, Zipf-Mandelbrot fit, Clopper-Pearson 95%/99% CIs, and 20% held-out package generalization across real `/usr/bin`, `/usr/sbin`, `/usr/libexec`, systemd/D-Bus/desktop units, and Linux 6.x/7.x kernel threads.
2. **`exp2_live_proc_inspection.py`**: Tests live `PPID` tree reconstruction, `pidfd`/TOCTOU pinning, `cwd`/open-file/socket/pipe-peer spatial "where" correlation, latency, and `0%` secret leakage on a spawned benign multi-process tree.
3. **`exp3_masquerading_falsification.py`**: Compares naive `comm`/basename explanations (`M_naive`) against identity-verified, evidence-bound inspection (`M_verified`) across 8 adversarial masquerading/injection scenarios and 4 benign minimal-pair twins.
4. **`exp4_deep_scan_latency.py`**: Benchmarks real `hearthprobe.scan_file`, `explain_binary_bytes`, and `LiveMemoryInspector.inspect_pid` latencies across 60 stratified real executables, comparing naive per-PID scanning (`S0`) vs inode-deduplicated two-pass streaming (`S1`).
5. **`exp5_explanation_quality.py`**: Audits 200 real executables comparing raw OS metadata vs deterministic plain-English realization for FKGL/FRE readability, unexplained acronym density, 5-question completeness, anti-reassurance invariants, and adversarial Pango/BiDi/ANSI UI-spoofing neutralization.
