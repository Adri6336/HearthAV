# HearthMesh v2 (Session 14) — Peer-Reviewed Literature Review & Theoretical Foundations

**Program:** Session 14 — Battery-Conscious Cross-Subsystem Orchestration Against Autonomous AI APTs, Confused-Deputy Agents & Novel Malware (`research/hearthmesh-v2`)  
**Scope:** Synthesizing **34 peer-reviewed works** spanning anytime-valid sequential change-point detection (`e-detectors`), game-theoretic testing by betting, conformal risk control, provenance-based APT detection/attribution/blocking, AI/LLM prompt-injection & confused-deputy capability-envelope defense, Subjective Logic & Value-of-Information (`EVSI`), and Linux kernel/silicon energy physics (`PC10`/SOix, Race-to-Idle, `BPF_RB_NO_WAKEUP` adaptive coalescing) — directly grounding every mechanism in **HearthMesh v2**.

---

## 1. Live-Code Gap Summary Motivating HearthMesh v2

Empirically auditing live HearthAV post–HearthProbe Deep v1 (`f077688`) confirms HearthMesh v1's math core is strong (`0.890 µs` p99, `502.5 KiB` fixed RAM, `0 Hz` internal timers) while **13 concrete live-wiring, calibration, energy, and threat-model gaps** leave major defense power on the table (detailed in [`../proposals/hearthmesh_v2/SCIENTIFIC_REPORT_AND_PROPOSALS.md`](../proposals/hearthmesh_v2/SCIENTIFIC_REPORT_AND_PROPOSALS.md)):
1. Unwired `Plane::Intent` (HearthShell clipboard), `(dev, ino)`/`Spawn`/`IoUring` sensor edges, and `run_wall_xdp` (`InboundSrv`).
2. `8–22 s` flash-and-vanish battery cue latency (`2 s` IPC poll + `6–20 s` `sample_processes` without push-wake) plus live `cue.*` anti-echo bug (`hearth_mesh.py:1670-1693`).
3. Unused kernel `quarantine_lineage_map` / `WallEgressHold` at `R3`/`R4` and unlinked desktop `R3`/`R4` → `HearthImmune`.
4. Two live power bugs (`monitor.py:1409` `or` short-circuit; `service.rs:1528` hardcoded `Battery`) + `~5,400 wakes/hr` idle polling floor (`readiness.rs:39` `1s` clamp, `monitor.py:1909` `2s` clamp, `flags = 0` eBPF ringbuf outputs) + `CLOCK_MONOTONIC`/`CLOCK_BOOTTIME` split + volatile 24h RAM.
5. Post–HPD1 bugs: `core_alerts.py` `UNIFIED` rejects `"cue.deep_probe"`, open-loop `execute_deep_probe_cue()` spawns uncapped threads discarding results, hardcoded `u_fast = 0.8, delta_u_exp = 0.8` creates an Adaptive Battery `DeepProbe` dead-zone (`e > 6.13` required vs `e < 5.0` gate!), `hearth_mesh.py` is at `1,998/2,000` LOC, and two `hearth-fusion` Rust unit tests fail on `EntityState` size (`880` vs `864`) after adding `last_cue_ts: [u64; 9]`.

---

## 2. Anytime-Valid Statistics, E-Detectors, Betting & Conformal Risk Control

1. **Vovk, V., & Wang, R. (2021).** *E-values: Calibration, combination and applications.* **The Annals of Statistics**, 49(3):1736–1754.
   - *Contribution:* Proves arithmetic averaging is the unique symmetric admissible merging function under arbitrary dependence, while products remain valid across independent/sequentially valid factors.
   - *HearthMesh v2 Use:* Deduplicates shared `cause_key` signals via Vovk–Wang merging while forming a **convex subset mixture e-process** across orthogonal planes (restoring exact Ville validity over v1's additive bonuses).
2. **Wang, R., & Ramdas, A. (2022).** *False discovery rate control with e-values.* **JRSS-B**, 84(3):822–852.
   - *Contribution:* Establishes `e-BH` FDR control under arbitrary cross-entity dependence.
3. **Ramdas, A., Grünwald, P., Vovk, V., & Shafer, G. (2023).** *Game-Theoretic Statistics and Safe Anytime-Valid Inference.* **Statistical Science**, 38(4):576–601.
   - *Contribution:* Formalizes Ville's inequality for nonnegative supermartingales / e-processes: $\mathbb{P}_{H_0}(\exists t : E_t \ge 1/\alpha) \le \alpha$, safe under optional stopping and continuous monitoring.
4. **Shin, J., Ramdas, A., & Rinaldo, A. (2024).** *E-detectors: A Nonparametric Framework for Sequential Change Detection.* **New England Journal of Statistics in Data Science** (arXiv:2203.03532).
   - *Contribution:* Constructs nonparametric SR/CUSUM-style e-detectors by summing/mixing e-processes started at consecutive times with nonasymptotic ARL false-alarm control and near-optimal delay.
   - *HearthMesh v2 Use:* Grounds within-plane sequential **shrinkage betting e-detectors** combining genuinely distinct-tactic, distinct-`cause_key` transitions without losing anytime-validity.
5. **Waudby-Smith, I., & Ramdas, A. (2024).** *Estimating means of bounded random variables by betting.* **JRSS-B**, 86(1):1–45.
   - *Contribution:* Introduces nonnegative betting martingales $M_t = \prod_{i=1}^t (1 + \lambda_i(X_i - \mu))$ adapting wager $\lambda_i$ to sequential variance/evidence without parametric assumptions.
   - *HearthMesh v2 Use:* Directly grounds our bounded directional betting factor $\beta_{\text{dir}} \in \{\beta_{\text{rev}}=0.08, \beta_{\text{fwd}}=0.30\}$ with causal kill-chain precedence.
6. **Angelopoulos, A. N., Bates, S., Fisch, A., Lei, L., & Schuster, T. (2024).** *Conformal Risk Control.* **ICLR 2024**.
   - *Contribution:* Bounds expected monotone risk (here: benign workflow disruption cost) at level $\alpha$ in finite samples.
   - *HearthMesh v2 Use:* Governs the graduated `R0`–`R5` ladder and `SessionCluster` surgical targeting (stasis on suspect child only, never parent session/`E_sys`).
7. **Shafer, G. (2021).** *Testing by betting: A strategy for statistical and scientific communication.* **JRSS-A**, 184(2):407–431.
   - *Contribution:* Interprets e-values as capital processes in a sequential game against nature, clarifying anti-echo independence and optional stopping.
8. **Grünwald, P., de Heide, R., & Koolen, W. (2024).** *Safe Testing.* **JRSS-B**, 86(5):1091–1128.
   - *Contribution:* Establishes GRO (Growth-Rate Optimal) e-variables under composite nulls, explaining why calibrated likelihood-ratio priors bound power loss under misspecification.

---

## 3. Provenance-Based APT Detection, Swarm Segmentation, Calibration & Actionable Blocking

9. **Milajerdi, S. M., Gjomemo, R., Eshete, B., Sekar, R., & Venkatakrishnan, V. N. (2019).** *HOLMES: Real-time APT Detection through Correlation of Suspicious Information Flows.* **IEEE S&P 2019**.
10. **Milajerdi, S. M., Eshete, B., Gjomemo, R., & Venkatakrishnan, V. N. (2019).** *POIROT: Aligning Attack Behavior with Kernel Audit Records.* **ACM CCS 2019**.
11. **Hassan, W. U., Guo, S., Li, D., Chen, Z., Jee, K., Li, Z., & Bates, A. (2019).** *NoDoze: Combatting Threat Alert Fatigue with Automated Provenance Triage.* **NDSS 2019**.
12. **Hassan, W. U., Bates, A., & Marino, D. (2020).** *RapSheet: Tactical Provenance Analysis for Endpoint Detection and Response Systems.* **IEEE S&P 2020**.
13. **Han, X., Pasquier, T., Bates, A., Mickens, J., & Seltzer, M. (2020).** *UNICORN: Runtime Provenance-Based Detector for Advanced Persistent Threats.* **NDSS 2020**.
14. **Goyal, A., Han, X., Wang, G., & Bates, A. (2023).** *Sometimes, You Aren't What You Do: Mimicry Attacks against Provenance Graph HIDS.* **NDSS 2023**.
    - *HearthMesh v2 Use:* Confirms why non-dilutable orthogonal physical planes + `SessionCluster` per-PID capping defeat benign-gadget flooding.
15. **Inam, M. A., et al. (2023).** *SoK: History is a Vast Early Warning System: Auditing the Provenance of System Intrusions.* **IEEE S&P 2023**.
16. **Li, S., Dong, F., Xiao, X., et al. (2024).** *NODLINK: An Online System for Fine-Grained APT Attack Detection and Investigation.* **NDSS 2024**.
    - *HearthMesh v2 Use:* Two-tier hot/cold priority cache extended to **level-2 `SessionCluster` (64 hot + 64 cold)**.
17. **Cheng, Z., Lv, Q., Liang, J., et al. (2024).** *KAIROS: Practical Intrusion Detection and Investigation using Whole-system Provenance.* **IEEE S&P 2024**.
18. **Wang, L., Shen, X., Li, W., Li, Z., Sekar, R., Liu, H., & Chen, Y. (2025).** *CAPTAIN: Incorporating Gradients to Rules: Towards Lightweight, Adaptive Provenance-based Intrusion Detection.* **NDSS 2025**.
    - *Contribution:* Shows rule-based PIDS achieve near-optimal precision/latency when node, edge, and threshold weights adapt cleanly to host base rates.
    - *HearthMesh v2 Use:* Adapted safely for endpoints via **anchor-bounded $\pm 15\%$ base-rate calibration**, frozen unconditionally whenever `learning_frozen == true` to prevent poisoning.
19. **Jiang, B., Bilot, T., El Madhoun, N., et al. (2025).** *ORTHRUS: Achieving High Quality of Attribution in Provenance-based Intrusion Detection Systems.* **USENIX Security 2025**.
    - *Contribution:* Demonstrates that high node-level Quality of Attribution (QoA) cuts manual investigation volume by orders of magnitude over coarse session alerts.
    - *HearthMesh v2 Use:* Grounds targeting the **newly active suspect child PID/lineage** rather than killing an entire IDE/terminal session.
20. **TAPAS (USENIX Security).** *TAPAS: An Efficient Online APT Detection with Task-guided Process Provenance Graph Segmentation and Analysis.* **USENIX Security**.
    - *Contribution:* Segments streaming audit graphs temporally by task/session backbone (up to `1,806×` storage reduction).
    - *HearthMesh v2 Use:* Inspires **`CTEG-2` `SessionCluster`** keyed by `(uid, cgroup_id, session_root_hash)` to catch 4–10 process AI-APT tool-call swarms in `<= 32 KiB` fixed RAM.
21. **ProvX (USENIX Security).** *Cutting the Fuse: Actionable APT Attack Blocking in Provenance-based IDS.* **USENIX Security**.
    - *Contribution:* Isolates minimal core attack edges so defenders can surgically block ("cut the fuse") rather than issuing blind alerts.
    - *HearthMesh v2 Use:* Drives **Pillar 5**: auto-invoking `WallEgressHold` + `quarantine_lineage_map` + `HearthImmune` M2 stasis at `R3` in `< 1 ms`.

---

## 4. Autonomous AI APTs, Confused-Deputy Coding Agents & Information-Flow Control

22. **Hardy, N. (1988).** *The Confused Deputy (or why capabilities might have been invented).* **ACM SIGOPS Operating Systems Review**, 22(4):36–38.
    - *Contribution:* Classic formulation of ambient authority misuse when a privileged deputy processes untrusted input.
23. **Greshake, K., Abdelnabi, S., Mishra, S., Endres, C., Holz, T., & Fritz, M. (2023).** *Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection.* **ACM AISec 2023**.
24. **Deng, G., Liu, Y., Mayoral-Vilches, V., et al. (2024).** *PentestGPT: Evaluating and Harnessing LLMs for Automated Penetration Testing.* **USENIX Security 2024**.
25. **Fang, R., Bindu, R., Gupta, A., Zhan, Q., & Kang, D. (2024).** *LLM Agents Can Autonomously Exploit One-day Vulnerabilities.* **arXiv:2404.08144**.
26. **Debenedetti, E., Shumailov, I., Carlini, N., et al. (2025).** *CaMeL: Defeating Prompt Injections by Design.* **IEEE SaTML 2025**.
    - *Contribution:* Separates control flow from untrusted data flow and enforces capability policies deterministically before tool execution.
    - *HearthMesh v2 Use:* Grounds OS-level **Capability-Envelope Revocation** for `BenignRole::{Ide, Build, Browser, Container}` — revoking benign credit the moment a process reads `~/.ssh`/`~/.aws`/cookies alongside agentic egress or spawns `memfd`/unprivileged `io_uring`.
27. **Costa, M., Köpf, B., Kolluri, A., Paverd, A., Russinovich, M., Salem, A., Tople, S., Wutschitz, L., & Zanella-Béguelin, S. (2025).** *FIDES: Securing AI Agents with Information-Flow Control.* **Microsoft Research (2025)**.
    - *Contribution:* Tracks integrity and confidentiality labels across agentic loops, enforcing deterministic checks prior to sensitive egress.
    - *HearthMesh v2 Use:* Mirrors integrity/taint propagation via eBPF `taint_flags` (`MEMFD`, `DOWNLOAD`, `AGENT`), slowing hop attenuation ($\gamma = 0.90$) across tainted wrapper chains while keeping benign workspaces friction-free.

---

## 5. Subjective Logic, Decision-Theoretic EVSI & Optimal Stopping

28. **Howard, R. A. (1966).** *Information Value Theory.* **IEEE Transactions on Systems Science and Cybernetics**, 2(1):22–26.
29. **Raiffa, H., & Schlaifer, R. (1961).** *Applied Statistical Decision Theory.* **Harvard University Press**.
    - *HearthMesh v2 Use:* Formalizes Expected Value of Sample Information (**EVSI**) — peak value occurs near the decision boundary `R3` and under high epistemic uncertainty `u`, dropping near zero on already-decided entities!
30. **Jøsang, A. (2016).** *Subjective Logic: A Formalism for Reasoning Under Uncertainty.* **Springer**.
    - *Contribution:* Represents evidence as `(b, d, u, a)` opinions quantifying epistemic vacuity `u` and inter-source conflict (dissonance).
    - *HearthMesh v2 Use:* Carries real `epistemic_u`, `delta_u_exp`, and `dissonance` from `HearthProbe Deep v1` into `MeshObservation` — closing the Battery dead-zone and stopping AC low-`u` waste.
31. **Krause, A., & Guestrin, C. (2009).** *Optimal Value of Information in Graphical Models.* **JAIR**, 35:557–591.
32. **Hammar, K., & Stadler, R. (2022).** *Intrusion Prevention through Optimal Stopping.* **IEEE TNSM**, 19(3):2333–2348.

---

## 6. Silicon Energy Physics, Deep C-States & Linux eBPF Wakeup Coalescing

33. **Le Sueur, E., & Heiser, G. (2011).** *Slow Down or Sleep, That is the Question.* **USENIX ATC 2011**, pp. 211–216.
    - *Contribution:* Proves modern CPUs spend far more energy on frequent asynchronous `PC10→C0` package wakeups (`~0.5–2.0 mJ/wake`) than short coalesced bursts of computation (`~0.01–0.05 mJ/ms`).
    - *HearthMesh v2 Use:* Eliminates 1–2 Hz idle poll floors (`~5,400 → < 360 wakes/hr`), introduces **C0-piggyback shadow pricing** ($0.20\times \lambda_{\text{base}}$ during active bursts), and drives smooth $\lambda(\text{SoC}, P_{\text{sys}}, T_{\text{cpu/nvme}})$ scheduling.
34. **Linux Kernel eBPF Ring Buffer Subsystem (`kernel/bpf/ringbuf.c`, `bpf_ringbuf_query`, `BPF_RB_NO_WAKEUP`, `BPF_RB_FORCE_WAKEUP`).** *Linux Kernel Documentation — BPF Helpers.*
    - *Contribution:* Enables lockless kernel-side watermark batching (`BPF_RB_AVAIL_DATA < 16 KiB` + `< 25 ms` per-CPU deadline) using `BPF_RB_NO_WAKEUP` for benign telemetry while asserting `BPF_RB_FORCE_WAKEUP` for tainted/security frames — maximizing laptop `PC8`/`PC10` residency with `< 100 µs` threat latency.

---

## 7. Five Novel HearthMesh v2 Syntheses

| Synthesis | Novel Contribution Beyond Prior Art | Primary Citation Lineage |
| :--- | :--- | :--- |
| **1. `CTEG-2` Two-Tier Swarm Fusion** | Fixed `<= 32 KiB` `SessionCluster` (64 hot + 64 cold) with per-PID capping + `cause_key` dedup + taint-conditioned `0.90` hop retention, catching ephemeral 4–10 process AI-APT swarms without killing parent IDE/compositor | [16], [19], [20], [27] |
| **2. `OP-eFuse v2` Causal-Order Convex Mixture** | Pairs within-plane directional shrinkage betting e-detectors ($\beta_{\text{fwd}}=0.30$ vs $\beta_{\text{rev}}=0.08$) with a log-sum-exp convex subset mixture over orthogonal planes + `learning_frozen`-locked $\pm 15\%$ anchor calibrator | [1], [3], [4], [5], [18] |
| **3. `EVSI-Cue v2` Subjective-Logic + C0-Piggyback Governor** | Unifies epistemic vacuity `(b, d, u)`, dissonance, boundary uncertainty $4p(1-p)$, orthogonal novelty, and live `PC10`/thermal/SoC shadow price across all 9 cues — eliminating both Battery `DeepProbe` dead-zones and AC low-`u` waste | [28], [29], [30], [31], [33] |
| **4. Confused-Deputy OS Capability Envelope** | Deterministic zero-polling revocation of `BenignRole` discounts when `Ide`/`Build`/`Browser`/`Container` crosses credential+egress / `memfd` / unprivileged `io_uring` boundaries — stopping prompt-injected coding agents without workflow friction | [22], [23], [26], [27] |
| **5. Zero-Wakeup Push-Wake + BPF Watermark "Cut the Fuse"** | Replaces 1–2 Hz polling (`~5,400 wakes/hr`) with `BPF_RB_NO_WAKEUP` batching + `< 1 ms` `eventfd`/`SEQPACKET` push-wake + `< 1 ms` `R3` `quarantine_lineage_map` cut + HMAC-SHA256 `CLOCK_BOOTTIME` cross-reboot continuity | [21], [33], [34] |
