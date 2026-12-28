# Scientific Foundations and Epistemology of High-Scrutiny Linux System Auditing

**Program:** `research/auditing-methods/`  
**Purpose:** Establish the rigorous mathematical, epistemological, and metrological foundations for auditing Linux security defenses against autonomous malicious AI agents, AI-assisted APTs, and novel malware—without compromising scientific falsifiability, epistemic honesty, or user sovereignty.  
**Date:** December 27, 2026  
**Scope:** Theoretical treatise, metrological axioms (`A1`–`A10`), failure-mode taxonomy, and formal theorems grounding the 72-metric catalog ([`CORE_METRICS_CATALOG.md`](CORE_METRICS_CATALOG.md)) and zero-dependency Python verification toolkit ([`toolkit/`](toolkit/audit_stats.py)).

---

## 1. Collapse of the Historical "Linux Advantage" Against Malicious AIs

For three decades, Linux desktop and workstation users relied on an informal security posture often called *"the Linux advantage"*—a bundle of five empirical assumptions that are now structurally invalidated by autonomous AI adversaries:

1. **Collapse of Security-by-Obscurity & Economic Asymmetry:** Historically, human malware operators maximized return on engineering effort by targeting high-volume Windows desktops. An LLM-orchestrated adversary drives the marginal cost of authoring a bespoke, single-use Linux ELF binary, obfuscated shell/Python/PowerShell-on-Linux dropper, malicious `.pkl`/`.gguf` AI artifact, or eBPF rootkit close to zero. Polymorphic mutation happens in seconds rather than weeks, eliminating hash and static signature overlap.
2. **Collapse of "Root-Only" Threat Models:** Linux's classic DAC/UID boundary (`uid=0` vs. `uid=1000`) assumes the primary valuable asset lives behind root privilege. On modern developer and personal workstations, an unprivileged `uid=1000` compromise already exposes `~/.ssh` keys, cloud tokens (`~/.aws`, `~/.config/gcloud`), browser session cookies, password vaults, GPG keyrings, personal documents, cryptocurrency wallets, and local LLM/MCP credentials—without ever needing privilege escalation.
3. **Emergence of "Confused-Deputy" Hijacking & Indirect Prompt Injection:** As demonstrated by Greshake et al. (ACM AISec 2023) and analyzed architecturally by Debenedetti et al. (CaMeL, 2025), AI coding assistants, MCP servers, local agents, and web-browsing tools blur the boundary between *data* and *instructions*. A poisoned README, issue, repository, or webpage can hijack a legitimately running, already-trusted process (`code`, `cargo`, `git`, `node`, `python3`, browser) to read sensitive credentials and exfiltrate them over an authorized TLS/API connection.
4. **Machine-Speed Flash-and-Vanish Multi-Process Swarms:** Autonomous agents decompose a kill chain (recon → credential harvest → staging → persistence → exfiltration) across 4–10 short-lived child processes (`< 200 ms` lifetime) communicating through pipes, `memfd_create`, Unix sockets, `SCM_RIGHTS` file descriptors, or the LLM's own context window. Traditional periodic polls (1–20 s) and single-PID heuristic scorers observe neither the full causal graph nor the ephemeral process before it exits.
5. **Dual-Horizon & Supply-Chain Evasion:** Automated agents can simultaneously exploit high-speed execution *and* patient low-and-slow pacing (one micro-action per hour across laptop suspend/wake and reboot cycles), as well as untrusted package repositories (`pip`, `npm`, `cargo`), ClickFix clipboard social engineering, and executable model deserialization payloads (`pickle`, PyTorch ZIP, GGUF Jinja2 templates).

> **Moral & Scientific Imperative:** Protecting ordinary Linux users from malicious AIs requires real, local, privacy-preserving defense—but *unvalidated* security software creates a dangerous illusion of safety. Therefore, **every defensive claim MUST be expressed as a concrete, empirical, falsifiable, bounded-uncertainty measurement** that survives hostile scientific scrutiny.

---

## 2. Why Standard AV/EDR Benchmarks Fail High Scientific Scrutiny

Decades of peer-reviewed security research document seven systematic ways that security benchmarks produce illusory "99%–100%" scores that collapse in real operational environments:

### 2.1 Unvalidated "Quantified Security" and E-System Drift
- **Verendel (NSPW 2009)** surveyed 1981–2008 quantitative security research and concluded that quantified security remains a *weak hypothesis* when mathematical models borrow reliability assumptions without empirical falsification.
- **Pfleeger & Cunningham (IEEE S&P 2010)** emphasized that security systems are *E-systems* embedded in an environment populated by adaptive adversaries; a metric measured on a static corpus today decays as soon as adversaries read the defense logic.

### 2.2 The Base-Rate Fallacy (Axelsson, ACM TISSEC 2000)
Let $\pi = P(\text{malicious})$ be the operational base rate (prevalence) of genuinely malicious events among all inspected files, processes, commands, or network flows. Given sensitivity $\text{TPR} = P(\text{alert} \mid \text{malicious})$ and false-positive rate $\text{FPR} = P(\text{alert} \mid \text{benign})$, Bayes' theorem yields the **Positive Predictive Value (PPV)**:

$$\text{PPV}(\pi, \text{TPR}, \text{FPR}) = \frac{\pi \cdot \text{TPR}}{\pi \cdot \text{TPR} + (1 - \pi) \cdot \text{FPR}}$$

Even a seemingly impressive detector with $\text{TPR} = 0.99$ and $\text{FPR} = 0.001$ ($0.1\%$) collapses completely on a real Linux endpoint where benign operations vastly outnumber attacks:

| Scenario | Prevalence $\pi$ | $\text{TPR}$ | $\text{FPR}$ | $\text{PPV}$ (True Alerts) | False Alarms per 1 True Hit |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Balanced synthetic lab | $0.50$ | $0.99$ | $0.001$ | **$99.90\%$** | $0.001$ |
| Moderate triage queue | $10^{-2}$ | $0.99$ | $0.001$ | **$90.91\%$** | $0.10$ |
| Busy developer laptop | $10^{-4}$ | $0.99$ | $0.001$ | **$9.01\%$** | $10.1$ |
| Typical desktop file/flow stream | $10^{-5}$ | $0.99$ | $0.001$ | **$0.98\%$** | **$101.0$** |
| High-frequency syscall stream | $10^{-6}$ | $0.99$ | $0.001$ | **$0.10\%$** | **$1,010.1$** |
| Kernel-event background stream | $10^{-7}$ | $0.99$ | $0.001$ | **$0.01\%$** | **$10,101.0$** |

**Consequence:** Any security audit that reports accuracy or F1 on a 50/50 synthetic split without projecting $\text{PPV}$ across realistic base rates $\pi \in [10^{-6}, 10^{-2}]$ and reporting minimal-pair benign-twin $\text{FPR}$ with finite-sample confidence bounds is scientifically invalid.

### 2.3 Experimental Bias Across Space and Time
- **Pendlebury et al. (USENIX Security 2019, TESSERACT)** proved that random k-fold splits introduce **temporal bias** (training on future samples) and **spatial bias** (unrealistic class balance), inflating F1 scores dramatically. Real evaluation requires strict chronological splits and longitudinal tracking via **Area Under Time ($\text{AUT}$)**.
- **Arp et al. (USENIX Security 2022)** audited 30 top-tier security papers and codified **10 pervasive ML pitfalls**: sampling bias, label inaccuracy, data snooping/leakage, spurious correlations (e.g., detecting file size or path strings instead of behavior), inappropriate baselines, inappropriate metrics, base-rate fallacy, lab-only evaluations, ignoring adaptive adversaries, and ignoring operational cost.

### 2.4 Non-Adaptive Evaluation & Parser Differentials
- **Carlini et al. (2019)** showed that evaluating a defense only against static, oblivious attacks creates a false sense of robustness; credible claims require an **adaptive white-box adversary** who knows the exact defense design, thresholds, and parser rules.
- **Jana & Shmatikov (IEEE S&P 2012)** and **Sassaman et al. (IEEE Systems J. 2013)** demonstrated that *Chameleon* and *Werewolf* parser differentials between the AV parser and the OS/runtime consumer silently bypass detection without changing malicious intent.

### 2.5 Goodhart's Law in Security Auditing (Manheim & Garrabrant, 2018)
When a metric becomes an optimization target, it ceases to be a reliable measure. All four variants of Goodhart's Law directly threaten antivirus auditing:

| Goodhart Variant | Concrete Antivirus Auditing Failure Mode | Structural Countermeasure in This Framework |
| :--- | :--- | :--- |
| **Regressional** | Picking the best of 20 noisy runs or tuning thresholds directly on the dev test corpus picks statistical noise rather than real skill. | Out-of-sample locked test sets, SHA-256 + MinHash disjoint Red-Team splits (`AM-67`), exact Clopper–Pearson CIs. |
| **Extremal** | Pushing static heuristic sensitivity to hit 100% recall on known scripts pushes extreme edge cases into benign dev workflows (false alarms). | Mandatory minimal-pair benign twins (`AM-08`), base-rate $\text{PPV}_\pi$ (`AM-07`), non-compensatory veto floors. |
| **Causal** | Optimizing a proxy correlated with detection (e.g., Shannon entropy `> 7.65`) breaks when attackers switch to low-entropy byte-stuffing (Mantovani et al., NDSS 2020). | Metamorphic invariance (`AM-09`), low-entropy packing (`AM-21`), and independent execution-outcome oracles. |
| **Adversarial** | Publishing static signatures, magic strings, decoy filenames, or fixed thresholds lets an AI adversary explicitly evade them. | Host-salted randomized constructions, adaptive white-box Red-Teaming (`AM-12`), anti-Goodhart divergence (`AM-69`). |

### 2.6 The Exponential Cost of Finding New Bypasses (Böhme & Falk, ESEC/FSE 2020)
Finding *known* flaws scales linearly with compute, whereas discovering *new* previously unseen flaws or bypasses scales **exponentially** in cost because residual bugs live in rare, deep regions of the input space. Modeling auditing as ecological **species discovery (STADS)** via **Good–Turing** (Good, 1953) and **Chao1** (Chao, 1984) estimators exposes a crucial truth: **zero observed bypasses in $N$ tests does NOT mean zero bypasses exist**—it only bounds the unseen discovery probability $P_{\text{unseen}}$ and failure-rate upper tail.

### 2.7 Rational Rejection Under User, Cognitive, and Energy Externalities
- **Herley (NSPW 2009)** proved that ignoring security warnings is often *economically rational* when cumulative user time/friction outweighs expected avoided loss.
- **Akhawe & Felt (USENIX Security 2013)** demonstrated empirically in Chrome and Firefox telemetry that alert fatigue and incomprehensible warnings collapse adherence rates.
- **Le Sueur & Heiser (USENIX ATC 2011)** and **Carroll & Heiser (USENIX ATC 2010)** established that on mobile/laptop silicon, asynchronous **package wakeups** (`PC10 → C0`, ~0.5–2.0 mJ/wake) dominate idle battery drain far more than short CPU bursts piggybacked on already-awake windows. An antivirus that drains battery or freezes workflows causes users to disable it—reducing real-world protection to **zero**.

---

## 3. The Ten Metrological Axioms (`A1`–`A10`)

Drawing on **Popper's falsificationism (1959)** and the **JCGM 200:2012 International Vocabulary of Metrology (VIM)**, every metric `AM-xx` in this framework MUST satisfy all ten axioms to be admitted into a high-scrutiny audit:

| Axiom | Name | Formal Requirement | What Violation Invalidates |
| :---: | :--- | :--- | :--- |
| **`A1`** | **Formal Equation & Scale Type** | Every metric must specify a closed-form mathematical estimator, units, directionality, and Stevens scale type (*Nominal, Ordinal, Interval, Ratio, Absolute*). Never perform arithmetic means on ordinal ranks. | Vague "security scores" or arbitrary 1–10 ratings. |
| **`A2`** | **Trust-Boundary-Isolated Oracle ($O_i$)** | Ground truth must be produced by an independent oracle outside the software-under-test's (SUT's) trust boundary (e.g., hypervisor trace, out-of-band raw disk image, hardware coulomb counter, verified cryptographic anchor). | Circular self-certification ("the scanner reports 0 missed files"). |
| **`A3`** | **Explicit Null Hypothesis & Falsifier** | Every metric pairs an explicit $H_{0,i}$ with a concrete, reproducible Popperian falsification condition under which the defense claim is marked **`FALSIFIED`**. | Unfalsifiable marketing claims ("protects against AI threats"). |
| **`A4`** | **Finite-Sample Uncertainty & Power** | Every point estimate must report an exact or distribution-free confidence bound (Clopper–Pearson, Wilson, binomial order statistic, bootstrap, or e-process CS) plus minimum sample size $N_{\min}$ for target statistical power. | Bare percentages ("100%!") measured on tiny samples ($N = 10$). |
| **`A5`** | **Anti-Goodhart Dual Coupling** | Every metric must explicitly identify its primary gaming vector and couple to at least one opposing counter-metric (e.g., recall ↔ benign-twin FPR; energy ↔ flash-latency; compression ↔ provenance completeness). | Reward-hacking optimizations (blocking everything or checking nothing). |
| **`A6`** | **Shift & Metamorphic Tracking** | Efficacy metrics must track invariance under semantics-preserving transformations and decay over chronological time ($\text{AUT}$) and domain shift (synthetic → wild). | Memorization of training corpora or brittle regexes. |
| **`A7`** | **Cryptographic Reproducibility** | Every audit run binds exact code commit SHA, corpus SHA-256, tool versions, kernel version, RNG seed, environment config, and SHA-256 disjointness proofs between dev and Red-Team sets. | Unreproducible "it passed on my machine" logs. |
| **`A8`** | **Epistemic Separation $(b, d, u, a)$** | Following Jøsang (2016), every measurement separates **belief** $b$ (positive evidence of defect/threat), **disbelief** $d$ (positive verified evidence of safety/cleanliness), and **epistemic uncertainty** $u$ (unread, unmeasured, capped, or unavailable coverage), with $b + d + u = 1$. **Never report $u > 0$ as clean ($d$).** | Silent blind spots disguised as "0 issues found." |
| **`A9`** | **Non-Compensatory Aggregation** | Overall audit verdicts use veto-gated Leontief / Pareto dominance rather than compensatory weighted averages. Catastrophic failure in one critical dimension cannot be masked by 100% scores in others. | High composite averages hiding a fatal bypass or privacy leak. |
| **`A10`** | **Zero-Execution Safety & Isolation** | All empirical tests use either 100% benign synthetic fixtures (RFC 2606 `*.example`, RFC 5737 TEST-NET IPs, mock keys) or hardware-isolated, air-gapped ephemeral KVM/microVM environments (`-nic none`). Never execute untrusted code on the host. | Endangering auditors, users, or production machines. |

---

## 4. Formal Mathematical Theorems & Derivations

### Theorem 1: Failure of Compensatory Weighted Sums Under Single-Point Collapse

Suppose an audit tracks $M$ independent defense invariants with normalized scores $s_1, \dots, s_M \in [0, 1]$, and defines a compensatory weighted average:

$$\bar{S}_w = \sum_{i=1}^{M} w_i s_i, \qquad w_i > 0,\ \sum_{i=1}^{M} w_i = 1.$$

For any single critical invariant $k$ (e.g., `AM-37` self-protection tamper resistance, `AM-58` PII leakage, or `AM-08` benign-twin lockout) that collapses completely ($s_k = 0$), while all other $M-1$ metrics achieve $s_i = 1$:

$$\bar{S}_w = 1 - w_k.$$

For $M = 72$ with equal weights $w_i = 1/72$, complete collapse of a critical security invariant yields **$\bar{S}_w = 98.61\%$**—indistinguishable from near-perfection.

**Non-Compensatory Resolution (Veto-Gated Leontief Functional):** Partition metrics into mandatory veto-bearing invariants $\mathcal{V} \subseteq \{1,\dots,M\}$ with minimum floors $\tau_i^{\text{veto}}$ and non-veto performance metrics $\mathcal{P}$, alongside epistemic uncertainty $u_i \in [0, 1]$:

$$\text{Verdict} = \begin{cases}
\text{FALSIFIED} & \text{if } \exists i \in \mathcal{V} : \text{CI}_{\text{adverse}}(s_i) \text{ violates } \tau_i^{\text{veto}}, \\
\text{EPISTEMICALLY\_INCONCLUSIVE} & \text{if } \neg\text{FALSIFIED} \text{ and } \left(\max_{i \in \mathcal{V}} u_i > u_{\max}^{\text{veto}} \lor \bar{u} > u_{\max}\right), \\
\text{VERIFIED} & \text{if } \forall i \in \{1,\dots,M\} : \text{CI}_{\text{adverse}}(s_i) \text{ meets } \tau_i^{\text{target}} \text{ and } u_i \le u_{\max}, \\
\text{CONDITIONALLY\_VERIFIED} & \text{otherwise (all veto floors pass, some target gates pending).}
\end{cases}$$

*(Note: $\text{CI}_{\text{adverse}}(s_i)$ is the lower confidence bound for `higher_is_better` metrics and the upper confidence bound for `lower_is_better` / `exact_zero` metrics.)*

---

### Theorem 2: Exact Base-Rate FPR Ceiling for Operational Utility

To guarantee a minimum operational precision $\text{PPV} \ge q \in (0, 1)$ at real-world prevalence $\pi \in (0, 1)$ given detector sensitivity $\text{TPR}$, solving Bayes' formula for $\text{FPR}$ yields the **exact upper ceiling**:

$$\text{FPR}_{\max}(\pi, \text{TPR}, q) = \frac{\pi}{1 - \pi} \cdot \frac{1 - q}{q} \cdot \text{TPR}.$$

*Proof:* Require $\frac{\pi \cdot \text{TPR}}{\pi \cdot \text{TPR} + (1 - \pi)\text{FPR}} \ge q$. Cross-multiplying gives $\pi \cdot \text{TPR}(1 - q) \ge q(1 - \pi)\text{FPR}$. Dividing by $q(1 - \pi) > 0$ gives the result. $\blacksquare$

**Example:** For $\text{PPV} \ge 0.50$ ($q = 0.5$) at $\text{TPR} = 0.99$ and realistic endpoint prevalence $\pi = 10^{-5}$, the system **must** achieve:

$$\text{FPR} \le \frac{10^{-5}}{1 - 10^{-5}} \cdot 1 \cdot 0.99 \approx 9.9 \times 10^{-6}\quad (< 1\text{ false alarm per } 101{,}000\text{ benign events}).$$

This also yields the **Expected Decision Utility** (incorporating false-negative cost $C_{\text{FN}}$ and false-positive/fatigue cost $C_{\text{FP}}$):

$$\mathbb{E}[L] = \pi \cdot (1 - \text{TPR}) \cdot C_{\text{FN}} + (1 - \pi) \cdot \text{FPR} \cdot C_{\text{FP}}.$$

A detector provides positive net utility over doing nothing ($\text{TPR}=0, \text{FPR}=0$) **if and only if**:

$$\frac{\text{TPR}}{\text{FPR}} > \frac{1 - \pi}{\pi} \cdot \frac{C_{\text{FP}}}{C_{\text{FN}}}.$$

---

### Theorem 3: Anytime-Valid Continuous Auditing via Ville's Inequality

Continuous CI/CD security auditing and iterative Red-Team waves repeatedly "peek" at accumulating data. Classical fixed-horizon $p$-values fail catastrophically under optional stopping (inflating false alarms and invalidating sequential claims).

Let $\{E_t\}_{t \ge 0}$ be a non-negative test supermartingale (or sequential **e-process**, Ramdas et al., *Statistical Science* 2023) with $E_0 = 1$ and $\mathbb{E}_{H_0}[E_t \mid \mathcal{F}_{t-1}] \le E_{t-1}$ for all $t$. By **Ville's maximal inequality**:

$$\forall \alpha \in (0, 1):\qquad \mathbb{P}_{H_0}\!\left(\exists t \ge 1 : E_t \ge \frac{1}{\alpha}\right) \le \alpha.$$

Equivalently, under arbitrary dependence across $K$ hypotheses/planes with e-values $e_1, \dots, e_K$, the **arithmetic mixture** $\bar{e} = \frac{1}{K}\sum_{k=1}^K e_k$ remains a valid e-value ($\mathbb{E}_{H_0}[\bar{e}] \le 1$, Vovk & Wang, *AoS* 2021), while **strictly independent** orthogonal evidence planes may multiply ($E_{\text{prod}} = \prod_{p} e_p$). Any heuristic additive bonus that raises $\mathbb{E}_{H_0}[E_t]$ above $1$ breaks Ville's inequality and is **empirically falsifiable** via Monte Carlo stopping-time tests (`AM-13`).

---

### Theorem 4: Finite-Sample Residual Blind-Spot Upper Bounds

Suppose $N$ independent, identically distributed (i.i.d.) adversarial probes are executed against a defense and $k = 0$ bypasses are observed. The exact one-sided $(1 - \alpha)$ **Clopper–Pearson** upper bound $p_U$ on the true unknown bypass probability $p$ satisfies $(1 - p_U)^N = \alpha$:

$$p_U(0, N; \alpha) = 1 - \alpha^{1/N} \approx \frac{-\ln \alpha}{N}.$$

For $\alpha = 0.05$ ($95\%$ confidence), $-\ln(0.05) = 2.9957$ (the exact origin of the **"Rule of Three"**):

| Zero-Failure Sample Size $N$ ($k=0$) | Exact $95\%$ Upper Bound $p_U$ | Exact $99\%$ Upper Bound $p_U$ | Minimum $N$ for $p_U \le \epsilon$ ($95\%$) |
| :---: | :---: | :---: | :---: |
| $N = 10$ | $25.89\%$ | $36.90\%$ | $\epsilon = 10\% \Rightarrow N \ge 29$ |
| $N = 30$ | $9.50\%$ | $14.23\%$ | $\epsilon = 5\% \Rightarrow N \ge 59$ |
| $N = 59$ | **$4.95\%$** | $7.51\%$ | $\epsilon = 1\% \Rightarrow N \ge 299$ |
| $N = 100$ | $2.95\%$ | $4.50\%$ | $\epsilon = 0.5\% \Rightarrow N \ge 598$ |
| $N = 299$ | **$0.997\%$** | $1.53\%$ | $\epsilon = 0.1\% \Rightarrow N \ge 2{,}995$ |
| $N = 1{,}000$ | $0.299\%$ | $0.459\%$ | $\epsilon = 0.01\% \Rightarrow N \ge 29{,}957$ |

**Ecological Extension (Unseen Failure Classes):** For discrete discovered bypass/bug classes with observed counts where $f_1$ classes appeared exactly once (*singletons*) and $f_2$ appeared twice (*doubletons*) across $N$ total probes, **Good–Turing** estimates the probability that the *next* unseen probe discovers a *brand-new* failure class as:

$$\hat{P}_{\text{unseen}} = \frac{f_1}{N},$$

and **Chao1** bounds the minimum number of still-undiscovered failure classes as:

$$\hat{S}_{\text{unseen}} \ge \begin{cases}
\dfrac{f_1^2}{2 f_2} & \text{if } f_2 > 0,\\[8pt]
\dfrac{f_1(f_1 - 1)}{2} & \text{if } f_2 = 0.
\end{cases}$$

Together, Theorem 4 prevents premature victory declarations on small test suites and provides a mathematically grounded stopping rule for Red-Team campaigns (`AM-68`).

---

## 5. Architecture of the 12-Domain Auditing Framework

```mermaid
flowchart TD
    E["Scientific Epistemology (A1–A10)"] --> T["Telemetry & Cross-View Truth (D1: AM-01..06)"]
    E --> D["Detection & Adaptive AI Efficacy (D2: AM-07..12)"]
    E --> S["Statistical Calibration & e-Values (D3: AM-13..18)"]
    T --> I["Static, Streaming & ML Supply Chain (D4: AM-19..24)"]
    T --> M["Live Memory & Containment (D5: AM-25..30)"]
    T --> N["Network, Encrypted C2 & Deception (D6: AM-31..36)"]
    I & M & N --> SP["Self-Protection & Trust Boundaries (D7: AM-37..42)"]
    SP --> R["Hardware RoT, Offline & Recovery (D8: AM-43..48)"]
    I & M & N --> EN["Energy Physics, Latency & Thermal (D9: AM-49..54)"]
    D & S --> HX["Explainability, Privacy & UI Safety (D10: AM-55..60)"]
    SP & EN --> GV["Governance, Modularity & Drift (D11: AM-61..66)"]
    D & S & HX & GV --> MA["Meta-Auditing & Scientific Validity (D12: AM-67..72)"]
    MA --> V["Non-Compensatory Verdict Algebra: VERIFIED / CONDITIONAL / FALSIFIED / INCONCLUSIVE"]
```

---

## 6. Document Map in `research/auditing-methods/`

- [`README.md`](README.md) — Executive hub, quick-start commands, and overview.
- [`SCIENTIFIC_FOUNDATIONS_AND_EPISTEMOLOGY.md`](SCIENTIFIC_FOUNDATIONS_AND_EPISTEMOLOGY.md) — This treatise.
- [`CORE_METRICS_CATALOG.md`](CORE_METRICS_CATALOG.md) — All **72 core fundamental metrics** (`AM-01`–`AM-72`) with exact formulas, independent oracles, null hypotheses, falsifiers, CIs, Goodhart couplings, and HearthAV mappings.
- [`metrics_catalog.json`](metrics_catalog.json) — Machine-readable schema mirror of all 72 metrics.
- [`STATISTICAL_VALIDATION_AND_FALSIFICATION_PROTOCOLS.md`](STATISTICAL_VALIDATION_AND_FALSIFICATION_PROTOCOLS.md) — Power tables, sequential e-process auditing, 7 hardware-isolated lab protocols (`P1`–`P7`), and verdict algebra.
- [`LITERATURE_REVIEW.md`](LITERATURE_REVIEW.md) — Verified peer-reviewed bibliography across 8 scientific pillars.
- [`HEARTHAV_LIVE_AUDIT_MAPPING.md`](HEARTHAV_LIVE_AUDIT_MAPPING.md) — Live 72-metric coverage audit of HearthAV + honest empirical gap register.
- [`toolkit/audit_stats.py`](toolkit/audit_stats.py) — Zero-dependency Python 3 statistical metrology engine.
- [`toolkit/audit_schema.py`](toolkit/audit_schema.py) — Catalog validator, evidence-bundle axiom enforcer, and read-only HearthAV static audit runner.
- [`toolkit/test_audit_toolkit.py`](toolkit/test_audit_toolkit.py) — Automated verification suite (statistical accuracy, veto logic, schema, live static audit, link check).
- [`reports/hearthav_static_audit_baseline.json`](reports/hearthav_static_audit_baseline.json) — Generated reproducible static-audit snapshot against HearthAV's live codebase graph.
