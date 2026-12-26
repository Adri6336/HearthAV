# HearthImmune ML v2 (Session 4) — Scientific Lab Notebook

- **Branch:** `research/immune-ml-v2`
- **Status:** `RUNNING` — Phase 1 · Building 8-Archetype Temporal Corpus, Healing Harness & C0 Baseline
- **Started:** 2026-12-26 00:08:06 UTC · **Last Updated:** 2026-12-26 00:09:04 UTC
- **Secure VM Lab:** `READY` (Hardware KVM (hearthav-kvm-testvm:v1, Linux 6.8.0-163-generic, Landlock v4, -nic none), runs: 1)

## Headline HearthImmune ML & Battery Efficiency KPI Progression (KVM VM Measured)

| Indicator / Metric | Baseline (`S4_C0_BASELINE`) | Current | Delta |
| :--- | :---: | :---: | :---: |

## Session 4 Hypotheses Ledger (`H1`+)

| ID | Cycle | Status | Branch | Commit | Title |
| :--- | :---: | :---: | :--- | :---: | :--- |
| **H1** | S4-C0 | **PROPOSED** | `research/imm-ml/corpus-metrics` | `—` | Stateless Autoencoder & Deception-Only Baseline Deficiency on Temporal/Battery Regimes |
| **H2** | S4-C1 | **PROPOSED** | `research/imm-ml/ml-architectures` | `—` | Dense ODE-Solved Liquid Time-Constant Network (Hasani et al., AAAI 2021) |
| **H3** | S4-C1 | **PROPOSED** | `research/imm-ml/ml-architectures` | `—` | Head-to-Head Edge ML Ablation: OnlineHD, minGRU, minGRU-CT, and Dense CfC |
| **H4** | S4-C2 | **PROPOSED** | `research/imm-ml/ml-architectures` | `—` | Sparse Event-Driven Quantized Delta-LIF-NCP-CfC Architecture |
| **H5** | S4-C3 | **PROPOSED** | `research/imm-ml/immune-fusion` | `—` | Anchor-Bounded Conformal PID + Anytime-Valid e-Process Closed-Loop Healing Bridge |
| **H6** | S4-C4 | **PROPOSED** | `research/imm-ml/redteam` | `—` | Independent Read-Only Red-Team Adversarial Wargame (Law 4) |
| **H7** | S4-C5 | **PROPOSED** | `research/imm-ml/blue-hardening` | `—` | Blue-Team Root-Cause Hardening & Law 5 Unseen Generalization Audit |

### H1: Stateless Autoencoder & Deception-Only Baseline Deficiency on Temporal/Battery Regimes [PROPOSED]

- **Owner:** Immune-ML Corpus & Metrics Scientist · **Branch:** `research/imm-ml/corpus-metrics` · **Commit:** `pending`
- **Problem:** Current HearthAV ML (adaptive.py 12->5->12 stateless autoencoder) processes isolated ticks without hidden temporal state or dt awareness, and monitor.py only triggers ImmuneEngine after a deception decoy or 3 cold-real files are already touched.
- **Hypothesis:** Measuring unmodified production adaptive.py + deception-only ImmuneEngine inside the KVM VM on our 8-archetype temporal telemetry & healing benchmark will expose severe gaps: TKCR < 60%, IDTR < 65%, and HEBG < 50% (high file blast radius before containment).
- **Null Hypothesis (H0):** H0: The existing stateless autoencoder + deception trap already achieves >= 90% temporal kill-chain recall, >= 90% irregular-dt invariance, and >= 85% blast-radius reduction, making new temporal ML unnecessary.
- **Acceptance Criteria:** Reproducible, SHA-256 deduplicated corpus (0 overlap between train/eval/test splits), deterministic KVM VM C0 baseline report covering all 8 metrics (TKCR, BTFR, IDTR, HEBG, BEEP, APDR, FRLA, ZREG).

### H2: Dense ODE-Solved Liquid Time-Constant Network (Hasani et al., AAAI 2021) [PROPOSED]

- **Owner:** Continuous-Time & Edge-ML Architect · **Branch:** `research/imm-ml/ml-architectures` · **Commit:** `pending`
- **Problem:** Stateless autoencoders miss multi-step low-and-slow Linux kill chains and degrade when laptop battery economy mode alters polling dt (3s -> 6-15s -> 60-600s suspend gaps).
- **Hypothesis:** A 16-neuron Dense LTC trained with BPTT and solved with Hasani et al.'s 6-step Fused ODE Solver will achieve TKCR >= 92%, IDTR >= 92%, bounded hidden states (Theorem 2), AND meet the laptop battery efficiency gate (BEEP >= 90%, cpu_duty_pct <= 0.25%).
- **Null Hypothesis (H0):** H0: While Dense ODE-LTC improves temporal recall and irregular-dt robustness over M0, its L=6 solver unfolding steps per tick (O(L*T)) executed densely on quiescent processes will violate the BEEP >= 90% battery energy and p99 latency gates (falsifying Dense LTC as a direct laptop deployment).
- **Acceptance Criteria:** TKCR >= 92.0%, BTFR <= 2.0%, IDTR >= 92.0%, BEEP >= 90.0%, infer_p99_us <= 500 us.

### H3: Head-to-Head Edge ML Ablation: OnlineHD, minGRU, minGRU-CT, and Dense CfC [PROPOSED]

- **Owner:** Continuous-Time & Edge-ML Architect · **Branch:** `research/imm-ml/ml-architectures` · **Commit:** `pending`
- **Problem:** Multiple modern low-power paradigms (OnlineHD, minGRU, minGRU-CT, CfC) claim superior speed/energy over ODE-based LTCs, but their real Pareto frontier on irregular-dt endpoint kill chains is unmeasured.
- **Hypothesis:** Closed-Form Continuous-Time (CfC, Hasani et al., Nature Machine Intelligence 2022) and continuous-time minGRU-CT (adapted from Feng et al., 2024) will dominate discrete minGRU and non-temporal OnlineHD on IDTR (>= 92%) while cutting architectural energy >= 5x vs Dense ODE-LTC.
- **Null Hypothesis (H0):** H0: Non-recurrent OnlineHD or discrete minGRU matches CfC on irregular-dt invariance (within 2% IDTR), or CfC fails to match ODE-LTC temporal recall on slow-burn kill chains.
- **Acceptance Criteria:** Controlled 8-model head-to-head table on identical splits with Horowitz (2014) energy accounting, KVM CPU duty cycle, TKCR, BTFR, and IDTR; winning closed-form continuous family >= 5x lower energy than ODE-LTC.

### H4: Sparse Event-Driven Quantized Delta-LIF-NCP-CfC Architecture [PROPOSED]

- **Owner:** Continuous-Time & Edge-ML Architect · **Branch:** `research/imm-ml/ml-architectures` · **Commit:** `pending`
- **Problem:** Even fast closed-form CfC runs dense FP32 matrix multiplies on 100% of ticks, wasting battery on 94% quiescent desktop processes and risking DRAM spillover if parameter footprints grow.
- **Hypothesis:** Combining 70%-sparse C. elegans NCP wiring (Lechner et al. 2020) + CfC closed-form dt dynamics (Hasani et al. 2022) + Delta-LIF event-driven quiescent skipping (Neil et al. 2017) + INT8/ternary L1d-resident weights (< 8 KiB, Ma et al. 2024; Horowitz 2014) will simultaneously achieve TKCR >= 96%, BTFR <= 1.0%, IDTR >= 95%, BEEP >= 92% (>= 80% idle skip), and pure-Python p99 <= 500 us.
- **Null Hypothesis (H0):** H0: Aggressive 70% sparsity, INT8/ternary quantization, or Delta-LIF skipping degrades slow-trickle ransomware recall (TKCR < 96%) or increases benign-twin FPR (> 1.0%).
- **Acceptance Criteria:** TKCR >= 96.0%, BTFR <= 1.0%, IDTR >= 95.0%, BEEP >= 92.0%, wakeup_skip_pct >= 80.0%, model_bytes <= 16384, infer_p99_us <= 500 us in KVM VM, zero third-party deps.

### H5: Anchor-Bounded Conformal PID + Anytime-Valid e-Process Closed-Loop Healing Bridge [PROPOSED]

- **Owner:** HearthImmune Closed-Loop Integration Engineer · **Branch:** `research/imm-ml/immune-fusion` · **Commit:** `pending`
- **Problem:** Raw anomaly scores lack finite-sample FPR guarantees under benign workload regime shifts, are vulnerable to boiling-frog online threshold poisoning, and are not wired to trigger HearthImmune's graduated M1 throttle / M2 stasis before ransomware or exfiltration completes.
- **Hypothesis:** Integrating Anchor-Bounded Conformal PID calibration (Angelopoulos et al. 2023; Gibbs & Candes 2024) + Safe Anytime-Valid e-Process accumulation (Ramdas et al. 2023) + HMAC-anchored W2-7 freeze/rollback into ImmuneEngine will achieve APDR >= 95%, HEBG >= 90% (>= 80% ransomware blast-radius reduction), 0.0% FCR, 100% undo fidelity, 0 E_sys lockouts, and 100% ZREG.
- **Null Hypothesis (H0):** H0: Conformal PID adaptation allows boiling-frog attackers to inflate alert thresholds, OR early M1/M2 ML triggers cause false containments on benign twins (BTFR > 1.0%) or regress existing immune tests.
- **Acceptance Criteria:** APDR >= 95.0%, HEBG >= 90.0%, blast_reduction_pct >= 80.0%, BTFR <= 1.0%, FCR = 0.0%, FRLA = 100.0%, ZREG = 100.0% (gen_docs.py --check EXIT 0 + all immune/monitoring tests PASS).

### H6: Independent Read-Only Red-Team Adversarial Wargame (Law 4) [PROPOSED]

- **Owner:** Independent Red-Team Reviewer · **Branch:** `research/imm-ml/redteam` · **Commit:** `pending`
- **Problem:** Self-evaluation by the engineering author risks blind spots against adaptive adversaries targeting Delta-LIF wake thresholds, suspend-gap decay, PID calibration drift, and wakeup-storm battery DoS.
- **Hypothesis:** An independent read-only Red-Team Reviewer authoring SHA-256 disjoint unseen attack probes will probe all 6 novel attack surfaces and either uncover concrete evasive gaps (REVISE/REJECT) or confirm defense resilience (ACCEPT).
- **Null Hypothesis (H0):** H0: Red-Team discovers zero exploitable bypasses, poisoning drifts, or battery-DoS vectors.
- **Acceptance Criteria:** 0 SHA-256 overlap with dev corpus; explicit KVM-verified ACCEPT/REVISE/REJECT verdict.

### H7: Blue-Team Root-Cause Hardening & Law 5 Unseen Generalization Audit [PROPOSED]

- **Owner:** Blue-Team Hardening Engineer · **Branch:** `research/imm-ml/blue-hardening` · **Commit:** `pending`
- **Problem:** Any bypasses or battery/calibration defects uncovered by H6 must be remediated at root cause without overfitting.
- **Hypothesis:** Root-cause hardening of Delta-LIF cumulative drift tracking, multi-timescale liquid retention, rate-limited energy guardrails, and Conformal PID bounds will clear 100% of H6 Wargame probes AND 100% of 12 brand-new unseen Law 5 generalization probes while maintaining all 8 metrics green.
- **Null Hypothesis (H0):** H0: Fixes overfit H6 probes and fail unseen Law 5 generalization variants or regress BEEP/BTFR.
- **Acceptance Criteria:** Unconditional Red-Team Law 5 ACCEPT on H6 + 12 unseen generalization probes, 0 regressions, gen_docs.py --check EXIT 0.
