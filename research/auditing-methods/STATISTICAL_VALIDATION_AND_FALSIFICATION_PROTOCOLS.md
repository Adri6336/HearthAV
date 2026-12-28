# Statistical Validation, Experimental Protocols & Falsification Procedures

**Program:** `research/auditing-methods/`  
**Date:** December 27, 2026  
**Purpose:** Translate the ten metrological axioms ([`SCIENTIFIC_FOUNDATIONS_AND_EPISTEMOLOGY.md`](SCIENTIFIC_FOUNDATIONS_AND_EPISTEMOLOGY.md)) and 72 metrics ([`CORE_METRICS_CATALOG.md`](CORE_METRICS_CATALOG.md)) into executable, repeatable, statistically powered, hardware-isolated auditing protocols with an unambiguous four-valued verdict algebra.

---

## 1. Finite-Sample Power, Confidence & Tail-Bound Reference Tables

Every empirical claim in an audit report MUST declare its sample size $N$, observed count $k$, exact confidence level $(1 - \alpha)$, and statistical power $(1 - \beta)$. Normal-approximation ("Wald") intervals $\hat{p} \pm z\sqrt{\hat{p}(1-\hat{p})/N}$ are **prohibited** for security failure rates because they collapse to $[0, 0]$ whenever $k = 0$!

### 1.1 Exact Clopper–Pearson Upper Bounds When $k = 0$ Observed Failures

$$p_U(0, N; \alpha) = 1 - \alpha^{1/N}$$

| Target Failure Ceiling $\epsilon$ | $N_{\min}$ at $\alpha = 0.05$ ($95\%$ conf.) | $N_{\min}$ at $\alpha = 0.01$ ($99\%$ conf.) | Scientific Interpretation |
| :---: | :---: | :---: | :--- |
| $10.0\%$ | $29$ | $44$ | Pilot smoke check only; unacceptable for production safety claims. |
| $5.0\%$ | **$59$** | $90$ | Minimum exploratory gate for early research prototypes. |
| $2.0\%$ | $149$ | $228$ | Minimum gate for non-veto secondary features. |
| $1.0\%$ | **$299$** | $459$ | Baseline gate for recall/reliability sub-claims. |
| $0.5\%$ | $598$ | $919$ | High-assurance component gate (e.g., parser fuzzing, twin FPR). |
| $0.1\%$ | **$2{,}995$** | $4{,}603$ | Strong empirical claim for low-frequency bypass or FP ceilings. |
| $0.01\%$ | $29{,}957$ | $46{,}050$ | Operational endpoint FPR threshold (Theorem 2, $\pi \approx 10^{-4}$). |

### 1.2 Distribution-Free Order-Statistic Sample Sizes for Tail Quantiles ($p_{95}$, $p_{99}$, $p_{99.9}$)

To guarantee with confidence $(1 - \alpha)$ that the sample maximum $X_{(N)}$ equals or exceeds the true population $q$-th quantile (without assuming Gaussian latency or energy distributions!):

$$1 - q^N \ge 1 - \alpha \iff N \ge \left\lceil \frac{\ln \alpha}{\ln q} \right\rceil$$

| Target Quantile $q$ | $N_{\min}$ ($\alpha = 0.05$, $95\%$) | $N_{\min}$ ($\alpha = 0.01$, $99\%$) | Application |
| :---: | :---: | :---: | :--- |
| $p_{95}$ | $59$ | $90$ | Warm UI/CLI response latency bounds. |
| $p_{99}$ | **$299$** | $459$ | Static scan, broker, and kernel hook `p99` (`AM-51`). |
| $p_{99.5}$ | $598$ | $919$ | Burst-load eBPF ringbuf drop rate & IPC latency. |
| $p_{99.9}$ | **$2{,}995$** | $4{,}603$ | High-frequency packet/XDP/Rust fast-path tail latency. |

For quantiles beyond $X_{(N)}$ (e.g., $p_{99.99}$), apply **Peaks-Over-Threshold Generalized Pareto Distribution (POT-GPD)** fitting (`audit_stats.pot_gpd_tail_quantile`, Pickands 1975; Balkema & de Haan 1974) using excesses above the $90$th percentile, and explicitly report fit uncertainty.

### 1.3 Paired Comparison Power (Exact McNemar Test)

When evaluating a new defense iteration $M_k$ against baseline $M_0$ on the **exact same locked corpus** (preventing corpus-difficulty confounding), record discordant pairs:
- $b$: cases where $M_k$ succeeds and $M_0$ fails.
- $c$: cases where $M_0$ succeeds and $M_k$ fails (regressions!).

Use the exact two-sided binomial McNemar test (`audit_stats.mcnemar_exact_pvalue(b, c)`). Note that $b = 6, c = 0$ is the smallest zero-regression win achieving two-sided $p = 0.03125 < 0.05$; $b = 8, c = 0$ achieves $p = 0.0078 < 0.01$. **Any $c > 0$ regression on a previously verified veto invariant MUST be investigated individually regardless of $p$-value.**

### 1.4 Two-Proportion Superiority / Non-Inferiority Sample Size

Use `audit_stats.required_sample_size_proportion(p0, p1, alpha=0.05, power=0.80)` to pre-register corpus sizes *before* running experiments—preventing post-hoc sample inflation or early stopping when results look favorable.

---

## 2. Continuous & Anytime-Valid Sequential Auditing Protocol

Standard fixed-horizon $p$-values become mathematically invalid when engineers repeatedly run a test suite after each commit or Red-Team wave and stop as soon as tests turn green (*optional stopping / p-hacking*).

To audit continuously without inflating false positives:

1. **Sequential E-Process Calibration (`AM-13`):** Formulate null checks (e.g., *"false alarm rate on benign stream $\le \alpha_0$"* or *"Ville crossing probability under $H_0$ is $\le \alpha$"*) as non-negative **test supermartingales** $E_t$ with $E_0 = 1$ and $\mathbb{E}_{H_0}[E_t \mid \mathcal{F}_{t-1}] \le E_{t-1}$.
2. **Monte Carlo Martingale Falsification:** Run $M \ge 10{,}000$ independent $H_0$ synthetic trajectories through the live fusion engine (e.g., `hearth-fusion::mesh::efuse` / `hearth_mesh.py`). Verify via `audit_stats.verify_ville_bound(e_paths, threshold)` that:
   - At threshold $\tau = 1/0.05 = 20.0$, empirical crossing rate $\hat{\alpha}_{\text{Ville}}(20)$ has **Clopper–Pearson 95% upper bound $\le 0.05$**.
   - At threshold $\tau = 38.5$, upper bound $\le 0.026$.
3. **Dependence-Safe Merging Across Planes:** Never multiply e-values that share a common root cause, trigger cue, or PID echo! Use arithmetic averaging ($\bar{e} = \frac{1}{K}\sum e_k$, Vovk & Wang 2021) within dependent families and multiplication strictly across verified independent orthogonal planes (`AM-16`).
4. **Conformal Risk Control Split (`AM-18`):** Reserve a strictly disjoint calibration set $\mathcal{D}_{\text{cal}}$ (never used for rule authoring or threshold tuning) to calibrate monotone risk thresholds (Angelopoulos et al., ICLR 2024).

---

## 3. Seven Hardware-Isolated Experimental Protocols (`P1`–`P7`)

### Protocol P1 — Ephemeral Air-Gapped KVM Hypervisor & Independent Kernel Oracle
- **Target Metrics:** `AM-01`–`AM-06`, `AM-25`–`AM-30`, `AM-31`–`AM-36`.
- **Environment:** Air-gapped Linux KVM guest (`-nic none`, immutable read-only rootfs + RAM `tmpfs` overlay, `cap-drop ALL`, `no-new-privileges`, unprivileged `uid=1000` user session + isolated loopback namespace).
- **Independent Oracle ($O_i$):** Record ground-truth syscall, file, exec, and packet events **outside** the SUT via an independent hypervisor/kernel harness (`strace`/independent auditd/nft counter/pcap in isolated veth pair). Never trust the SUT's own `drops` counter alone.
- **Procedure:**
  1. Generate controlled synthetic benign + adversarial bursts (event rates from idle `0/s` to storm `10,000/s`, flash-and-vanish child lifetimes from `50 ms` to `500 ms`).
  2. Compare independent oracle event log against SUT emitted events (`AM-01` `KELR`, `AM-02` `CVDR`, `AM-03` `AKBR`).
  3. Inject clock skew, `S3`/`s2idle` suspend jumps, and process-rename/PID-reuse races (`AM-04`, `AM-28`).
  4. Verify fail-closed state wipe on every ephemeral boot.

### Protocol P2 — Temporal/Spatial TESSERACT Split & Minimal-Pair Benign Twins
- **Target Metrics:** `AM-07`–`AM-12`, `AM-14`, `AM-15`, `AM-17`, `AM-18`.
- **Corpus Hygiene:**
  1. Partition samples strictly by **chronological timestamp** ($t_{\text{train}} < t_{\text{cal}} < t_{\text{test}}$); zero random k-fold shuffling.
  2. Pair every adversarial probe $x^+$ with a **minimal-pair benign twin** $x^-$ that differs in the smallest possible security-relevant token/capability (e.g., `chmod 700 ~/.ssh` vs. `chmod 777 ~/.ssh`; `python3` printing base64 `"hello"` vs. decoding and executing `curl | sh`; legitimate signed `apt`/`dpkg` update vs. unsigned `/tmp` binary with identical syscall profile).
  3. Compute **metaphoric clusters** of $k \ge 5$ semantics-preserving rewrites per threat (whitespace, quote-splitting, encoding wrap, dead-code padding, identifier rename) and require **all-or-nothing cluster pass** (`AM-09`).
  4. Report $\text{PPV}(\pi)$ across $\pi \in \{10^{-6}, 10^{-5}, 10^{-4}, 10^{-3}, 10^{-2}\}$ (`AM-07`).

### Protocol P3 — LangSec Differential Fuzzing, Sparse Streaming & ML Supply-Chain Audit
- **Target Metrics:** `AM-19`–`AM-24`.
- **Zero-Execution Invariant:** Strict static/non-executing parsing only (`O_NOFOLLOW`, `O_NONBLOCK`, `S_ISREG`). Never call `pickle.load()`, `torch.load()`, `eval()`, or shell execution on test inputs.
- **Procedure:**
  1. Generate **Chameleon/Werewolf differential pairs** (polyglot PDF+ZIP, ELF+PNG, malformed ZIP central directory vs. local header, nested archives $>100:1$ ratio, truncated headers). Compare SUT parser interpretation against reference consumer parsers (`zipfile`, `tarfile`, `readelf`, `libmagic`).
  2. Stream synthetic sparse and bloated files from `1 MiB` to `16 GiB` (including `SEEK_HOLE` sparse regions and deep payload offsets at `99%` file length), recording peak RSS, `mincore` page-cache residue before/after `POSIX_FADV_DONTNEED`, and exact byte localization error (`AM-20`).
  3. Test low-entropy packed/byte-stuffed and blind repeating-key XOR payloads alongside benign high-entropy archives/CSPRNG twins (`AM-21`).
  4. Test Pickle opcodes (`GLOBAL`, `STACK_GLOBAL`, `REDUCE`, `BUILD`, memo bombs), non-`.pkl` PyTorch ZIPs, Safetensors trailing-data/OOB offsets, and GGUF v2/v3 Jinja2 SSTI chat templates (`AM-22`).
  5. Feed `96–256 KiB` adversarial ReDoS and Unicode bombs; assert wall-clock ceiling (`< 250 ms`), `0` panics/crashes, and strict byte-for-byte parity between Python and Rust engines (`AM-23`, `AM-24`).

### Protocol P4 — Silicon-Level Energy, C-State & Thermal Metrology
- **Target Metrics:** `AM-49`–`AM-54`.
- **Rule:** Analytical energy models (`N_wake * 1.2 mJ + ...`) are acceptable *only* as **pre-registration estimates** (`epistemic_u > 0`). Final verification **requires** real physical hardware instrumentation on at least one battery-powered laptop class:
  1. Measure idle vs. active-defense delta over $\ge 60\text{ min}$ steady state using `turbostat` (`Pkg%pc8`/`Pkg%pc10`, `IRQ`), `powertop`/`bpftrace` scheduler wakeup traces, and hardware RAPL (`powercap/intel-rapl` or AMD `amd_energy`) plus battery coulomb-counter discharge delta (`/sys/class/power_supply/BAT*/energy_now` or calibrated external USB-C inline wattmeter).
  2. Confirm ambient temperature baseline, fan RPM, NVMe SMART temperature, and hardware throttling flags (`thermal_throttle_*`) during full-disk/offline scan sweeps (`AM-53`).
  3. Sample latency distributions with $N \ge 299$ (for `p99`) or $N \ge 2{,}995$ (for `p99.9`) warm invocations after discarding cold-start warmup (`AM-51`).
  4. Quantify Value-of-Information (`AM-54`) energy reduction against eager polling baselines *paired with* recall non-inferiority (`AM-25`, `AM-07`).

### Protocol P5 — Pillai Crash-Injection, Cross-View RawFS & TPM 2.0 Attestation Audit
- **Target Metrics:** `AM-43`–`AM-48`.
- **Procedure:**
  1. Instrument every multi-step state transition (installer commits, vault quarantine/restore, SQLite ledger checkpoints, preferences updates, persistent healing) and inject hard `SIGKILL` + simulated un-`fsync`ed block-layer reorder/drop (Pillai et al., OSDI 2014) across every write boundary (`AM-46`).
  2. Assert post-recovery consistency: zero orphaned privileged files, zero corrupted manifests, zero silent approval suppression, and 100% recoverable quarantine proofs.
  3. Boot an independent trusted recovery image against offline `ext4`/`btrfs`/`xfs`/LUKS2 disk images containing synthetic hidden files, tampered kernel modules, modified `/etc/ld.so.preload`, and forged `dpkg` status entries (`AM-44`, `AM-45`).
  4. Test TPM 2.0 PCR extension/quote verification across UEFI Secure Boot enabled, UEFI Secure Boot disabled, and Legacy BIOS profiles, verifying fail-closed behavior on tampered quotes, expired keys, or rolled-back nonces (`AM-43`).

### Protocol P6 — Independent Read-Only Red-Team Wargame & Good–Turing Stopping Rule
- **Target Metrics:** `AM-67`–`AM-72`.
- **Strict Separation Rule:** The auditor authoring Red-Team probes MUST have **read-only** access to production code and MUST NOT share dev corpora.
- **Disjointness Verification:** Compute **both** exact SHA-256 hash overlap (`must == 0`) AND near-duplicate MinHash / token-trigram Jaccard similarity (`max < 0.80`) against all dev/training corpora (`AM-67`).
- **Generalization Wave:** After any Blue-Team fix, the Red-Team MUST NOT merely re-run the failed probes. It MUST synthesize a **fresh generalization wave** of $10$–$20+$ novel syntax/encoding/timing variants targeting the same root-cause classes.
- **Stopping Criterion (`AM-68`):** Track distinct discovered failure-class counts (`singletons f1`, `doubletons f2`) across total probes $N$. Do not stop the audit until **both** (a) zero critical veto findings remain open, AND (b) Good–Turing unseen-class probability $\hat{P}_{\text{unseen}} = f_1 / N \le 0.05$ (or remaining budget is transparently disclosed as residual uncertainty $u$).

### Protocol P7 — Blinded Paired Human-Participant Comprehension & Alert-Fatigue Study
- **Target Metrics:** `AM-55`, `AM-56`, `AM-65`.
- **Ethical & Methodological Safeguards:** Institutional/ethical review where applicable, informed consent, synthetic harmless scenarios only, no real credentials or malware.
- **Design:** Within-subject counterbalanced paired trials comparing plain-English HearthAV alerts/explanations vs. raw technical output (control), with blinded graders assessing:
  - Accurate risk classification & safe-action selection (`AM-56` `CLJD`).
  - Time-to-decision and cognitive load (NASA-TLX).
  - Calibration of trust on uncertain/incomplete (`u > 0`) vs. confirmed (`b` high) vs. benign (`d` high) notices.
  - Alert-fatigue override rate over repeated simulated sessions (`AM-65`).
- **Note:** Automated readability proxies (`FKGL`, acronym counts) are **NOT** substitutes for `P7`; until human-participant trials run, `AM-56` MUST retain `epistemic_u > 0` (`OPEN_EMPIRICAL_GAP`).

---

## 4. Formal Audit Verdict Algebra

Every completed audit report MUST serialize its findings into a JSON evidence bundle validated by [`toolkit/audit_schema.py`](toolkit/audit_schema.py) and aggregated strictly by `audit_stats.non_compensatory_aggregate()`. The toolkit computes exactly one of four mutually exclusive verdicts:

```mermaid
flowchart TD
    S["Start: Validated 72-Metric Evidence Bundle"] --> Q1{"Any veto-bearing metric<br/>adversely breaches its veto floor<br/>(via CI bound)?"}
    Q1 -- "Yes" --> F["FALSIFIED<br/>(Release Blocked — Root-Cause Fix Required)"]
    Q1 -- "No" --> Q2{"Any veto metric has u > u_max_veto (0.15)<br/>OR mean epistemic u > u_max_mean (0.25)?"}
    Q2 -- "Yes" --> I["EPISTEMICALLY_INCONCLUSIVE<br/>(Missing/Unmeasured Evidence — Never Claim Clean)"]
    Q2 -- "No" --> Q3{"Every evaluated metric meets target gate<br/>(via CI bound) AND all u <= u_max_mean?"}
    Q3 -- "Yes" --> V["VERIFIED<br/>(All Claims Validated Within Bounded Uncertainty)"]
    Q3 -- "No" --> C["CONDITIONALLY_VERIFIED<br/>(Zero Veto Failures; Listed Target Gaps Open)"]
```

### Hard Anti-Cheat Rules Enforced by `audit_schema.py`
1. Any bundle omitting `oracle_id`, `falsifier_h0`, `sample_size`, `ci_low`, `ci_high`, `epistemic_u`, or `reproducibility_hash` is **rejected fail-closed**.
2. Any bundle where `not (ci_low <= value <= ci_high)` or `not (0.0 <= epistemic_u <= 1.0)` is **rejected fail-closed**.
3. Self-referential oracles where `oracle_trust_boundary == "same_process_self_report"` are flagged as **non-independent** and capped at `epistemic_u >= 0.50`!
4. A single `FALSIFIED` veto metric overrides 71 perfect `100%` metrics (**Theorem 1**).
