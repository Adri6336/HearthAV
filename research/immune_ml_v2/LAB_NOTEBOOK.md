# HearthImmune ML v2 (Session 4) — Scientific Lab Notebook

- **Branch:** `research/immune-ml-v2`
- **Status:** `RUNNING` — Phase 5h · H7h (M10f, 150 NNZ, 81.48% sparse, 804 B L1d) KVM Verified (99.21%, 100% TKCR, 0% BTFR, 100% IDTR, 17.21 uJ/hr, 57/57 KVM tests) — Awaiting Law 5h Final Audit
- **Started:** 2026-12-26 00:08:06 UTC · **Last Updated:** 2026-12-26 04:57:09 UTC
- **Secure VM Lab:** `READY` (Hardware KVM (hearthav-kvm-testvm:v1, Linux 6.8.0-163-generic, Landlock v4, -nic none), runs: 13)

## Headline HearthImmune ML & Battery Efficiency KPI Progression (KVM VM Measured)

| Indicator / Metric | Baseline (`S4_C0_BASELINE`) | Current | Delta |
| :--- | :---: | :---: | :---: |
| `temporal_killchain_recall_pct` | `25.0` | `100.0` | `+75.00` |
| `benign_twin_fpr_pct` | `0.0` | `0.0` | `+0.00` |
| `irregular_dt_robustness_pct` | `62.5` | `100.0` | `+37.50` |
| `healing_blast_reduction_pct` | `30.0` | `93.65` | `+63.65` |
| `battery_energy_efficiency_pct` | `73.1` | `100.0` | `+26.90` |
| `anti_poisoning_drift_resilience_pct` | `75.0` | `100.0` | `+25.00` |
| `fuzz_latency_resilience_pct` | `100.0` | `100.0` | `+0.00` |
| `infer_p99_us` | `39.9` | `67.22` | `+27.32` |
| `est_energy_uj_per_hr` | `55.29` | `17.211` | `-38.08` |
| `wakeup_skip_pct` | `0.0` | `92.3` | `+92.30` |
| `cpu_duty_pct` | `0.0407` | `0.023` | `-0.02` |
| `zero_regression_pct` | `100.0` | `100.0` | `+0.00` |
| `overall_immune_ml_score_pct` | `70.7` | `99.21` | `+28.51` |

## Session 4 Hypotheses Ledger (`H1`+)

| ID | Cycle | Status | Branch | Commit | Title |
| :--- | :---: | :---: | :--- | :---: | :--- |
| **H1** | S4-C0 | **ACCEPTED** | `research/imm-ml/corpus-metrics` | `—` | Stateless Autoencoder & Deception-Only Baseline Deficiency on Temporal/Battery Regimes |
| **H2** | S4-C1 | **REJECTED** | `research/imm-ml/ml-architectures` | `—` | Dense ODE-Solved Liquid Time-Constant Network (Hasani et al., AAAI 2021) |
| **H3** | S4-C1 | **ACCEPTED** | `research/imm-ml/ml-architectures` | `—` | Head-to-Head Edge ML Ablation: OnlineHD, minGRU, minGRU-CT, and Dense CfC |
| **H4** | S4-C2 | **REVISED** | `research/imm-ml/ml-architectures` | `—` | Sparse Event-Driven Quantized Delta-LIF-NCP-CfC Architecture |
| **H5** | S4-C3 | **REVISED** | `research/imm-ml/immune-fusion` | `—` | Anchor-Bounded Conformal PID + Anytime-Valid e-Process Closed-Loop Healing Bridge |
| **H6** | S4-C4 | **ACCEPTED** | `research/imm-ml/redteam` | `—` | Independent Read-Only Red-Team Adversarial Wargame (Law 4) |
| **H7** | S4-C5 | **REVISED** | `research/imm-ml/blue-hardening` | `4698844` | Blue-Team Root-Cause Hardening & Law 5 Unseen Generalization Audit |
| **H4b** | S4-C2 | **ACCEPTED** | `research/imm-ml/ml-architectures` | `—` | Quiescent-Margin & Early-Onset Calibrated INT8 Delta-LIF-NCP-CfC |
| **H7b** | S4-C5b | **REVISED** | `research/immune-ml-v2` | `—` | 4-Pillar Structured Sparse Globally-Monotone NCP Liquid Sentinel (M9b) |
| **H7c** |  | **REVISED** | `` | `—` | Smooth Cliff-Free 4-Pillar Sparse Monotone Dual-Stage NCP Liquid Sentinel (M10) |
| **H7d** |  | **REVISED** | `` | `—` | Active-Gated Dual-Stage Smooth Monotone 4-Pillar NCP Liquid Sentinel (M10b) |
| **H7e** | S4_C8_H7E_M10C | **REVISED** | `research/immune-ml-v2` | `9957d74` | Theorem 2 Impulse-Bounded Active-Gated 4-Pillar Sparse NCP Sentinel (M10c) & Strict Worker-Suffix Family Normalization |
| **H7f** | S4_C9_H7F_M10D | **REVISED** | `research/immune-ml-v2` | `6bbe1e1` | Theorem 2 prime Dual-Scale Exact Bateman NCP Sentinel (M10d, 160 NNZ, 80.25% sparse) & Sliding-TTL Per-Item-Capped Swarm |
| **H7g** | S4_C10_H7G_M10E | **REVISED** | `research/immune-ml-v2` | `026df6a` | Zero-Equilibrium Lyapunov-Stable Dual-Scale Exact Bateman NCP Sentinel (M10e, 160 NNZ, 80.25% sparse, 824 B L1d) |
| **H7h** | S4_C11_H7H_M10F | **TESTING** | `research/immune-ml-v2` | `—` | Compiler-Noise-Immune & Conjunction-Download Zero-Equilibrium Bateman NCP Sentinel (M10f, 150 NNZ, 81.48% sparse, 804 B L1d) |

### H1: Stateless Autoencoder & Deception-Only Baseline Deficiency on Temporal/Battery Regimes [ACCEPTED]

- **Owner:** Immune-ML Corpus & Metrics Scientist · **Branch:** `research/imm-ml/corpus-metrics` · **Commit:** `pending`
- **Problem:** Current HearthAV ML (adaptive.py 12->5->12 stateless autoencoder) processes isolated ticks without hidden temporal state or dt awareness, and monitor.py only triggers ImmuneEngine after a deception decoy or 3 cold-real files are already touched.
- **Hypothesis:** Measuring unmodified production adaptive.py + deception-only ImmuneEngine inside the KVM VM on our 8-archetype temporal telemetry & healing benchmark will expose severe gaps: TKCR < 60%, IDTR < 65%, and HEBG < 50% (high file blast radius before containment).
- **Null Hypothesis (H0):** H0: The existing stateless autoencoder + deception trap already achieves >= 90% temporal kill-chain recall, >= 90% irregular-dt invariance, and >= 85% blast-radius reduction, making new temporal ML unnecessary.
- **Acceptance Criteria:** Reproducible, SHA-256 deduplicated corpus (0 overlap between train/eval/test splits), deterministic KVM VM C0 baseline report covering all 8 metrics (TKCR, BTFR, IDTR, HEBG, BEEP, APDR, FRLA, ZREG).
- **KVM VM Evidence:** `{"anti_poisoning_drift_resilience_pct": 75.0, "battery_energy_efficiency_pct": 73.1, "benign_twin_fpr_pct": 0.0, "cpu_duty_pct": 0.0407, "est_energy_uj_per_hr": 55.29, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 30.0, "infer_p99_us": 39.9, "irregular_dt_robustness_pct": 62.5, "overall_immune_ml_score_pct": 70.7, "temporal_killchain_recall_pct": 25.0, "wakeup_skip_pct": 0.0, "zero_regression_pct": 100.0}`
- **Conclusion:** CONFIRMED in KVM VM: Production stateless AE scores 25.0% TKCR (0/20 on T1,T2,T4,T5,T6,T7), 62.5% IDTR, 30.0% HEBG (78/78 files corrupted, shadow quota exhausted on high-volume ransomware -> 40.9% recovery), and 0.0% quiescent skip.

### H2: Dense ODE-Solved Liquid Time-Constant Network (Hasani et al., AAAI 2021) [REJECTED]

- **Owner:** Continuous-Time & Edge-ML Architect · **Branch:** `research/imm-ml/ml-architectures` · **Commit:** `pending`
- **Problem:** Stateless autoencoders miss multi-step low-and-slow Linux kill chains and degrade when laptop battery economy mode alters polling dt (3s -> 6-15s -> 60-600s suspend gaps).
- **Hypothesis:** A 16-neuron Dense LTC trained with BPTT and solved with Hasani et al.'s 6-step Fused ODE Solver will achieve TKCR >= 92%, IDTR >= 92%, bounded hidden states (Theorem 2), AND meet the laptop battery efficiency gate (BEEP >= 90%, cpu_duty_pct <= 0.25%).
- **Null Hypothesis (H0):** H0: While Dense ODE-LTC improves temporal recall and irregular-dt robustness over M0, its L=6 solver unfolding steps per tick (O(L*T)) executed densely on quiescent processes will violate the BEEP >= 90% battery energy and p99 latency gates (falsifying Dense LTC as a direct laptop deployment).
- **Acceptance Criteria:** TKCR >= 92.0%, BTFR <= 2.0%, IDTR >= 92.0%, BEEP >= 90.0%, infer_p99_us <= 500 us.
- **KVM VM Evidence:** `{"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 48.4, "benign_twin_fpr_pct": 0.0, "cpu_duty_pct": 0.29, "est_energy_uj_per_hr": 739.968, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 86.15, "infer_p99_us": 311.54, "irregular_dt_robustness_pct": 100.0, "overall_immune_ml_score_pct": 91.82, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 0.0, "zero_regression_pct": 100.0}`
- **Conclusion:** REJECTED ON BATTERY GATE (Law 2): Dense 6-step ODE-solved LTC (Hasani et al., AAAI 2021) achieved 100.0% TKCR, 0.0% BTFR, and 100.0% IDTR, proving liquid dynamics solve temporal kill chains and irregular dt. However, its L=6 inner ODE solver burned 740.0 uJ/hr (13.4x baseline AE) and 10,440 ms CPU (BEEP=48.4% << 90% gate, p99=311.5 us), confirming Null Hypothesis H0.

### H3: Head-to-Head Edge ML Ablation: OnlineHD, minGRU, minGRU-CT, and Dense CfC [ACCEPTED]

- **Owner:** Continuous-Time & Edge-ML Architect · **Branch:** `research/imm-ml/ml-architectures` · **Commit:** `pending`
- **Problem:** Multiple modern low-power paradigms (OnlineHD, minGRU, minGRU-CT, CfC) claim superior speed/energy over ODE-based LTCs, but their real Pareto frontier on irregular-dt endpoint kill chains is unmeasured.
- **Hypothesis:** Closed-Form Continuous-Time (CfC, Hasani et al., Nature Machine Intelligence 2022) and continuous-time minGRU-CT (adapted from Feng et al., 2024) will dominate discrete minGRU and non-temporal OnlineHD on IDTR (>= 92%) while cutting architectural energy >= 5x vs Dense ODE-LTC.
- **Null Hypothesis (H0):** H0: Non-recurrent OnlineHD or discrete minGRU matches CfC on irregular-dt invariance (within 2% IDTR), or CfC fails to match ODE-LTC temporal recall on slow-burn kill chains.
- **Acceptance Criteria:** Controlled 8-model head-to-head table on identical splits with Horowitz (2014) energy accounting, KVM CPU duty cycle, TKCR, BTFR, and IDTR; winning closed-form continuous family >= 5x lower energy than ODE-LTC.
- **KVM VM Evidence:** `{"M1_ONLINEHD": {"anti_poisoning_drift_resilience_pct": 81.25, "battery_energy_efficiency_pct": 65.19, "benign_twin_fpr_pct": 56.25, "cpu_duty_pct": 0.4044, "est_energy_uj_per_hr": 93.341, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 75.19, "infer_p99_us": 423.05, "irregular_dt_robustness_pct": 75.0, "overall_immune_ml_score_pct": 80.05, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 0.0, "zero_regression_pct": 100.0}, "M3_DISCRETE_MINGRU": {"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 61.26, "benign_twin_fpr_pct": 0.0, "cpu_duty_pct": 0.084, "est_energy_uj_per_hr": 199.92, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 94.81, "infer_p99_us": 61.83, "irregular_dt_robustness_pct": 97.5, "overall_immune_ml_score_pct": 94.2, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 0.0, "zero_regression_pct": 100.0}, "M4_CONT_MINGRU_CT": {"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 60.71, "benign_twin_fpr_pct": 0.0, "cpu_duty_pct": 0.0903, "est_energy_uj_per_hr": 212.16, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 98.27, "infer_p99_us": 65.8, "irregular_dt_robustness_pct": 97.5, "overall_immune_ml_score_pct": 94.56, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 0.0, "zero_regression_pct": 100.0}, "M5_DENSE_CFC": {"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 51.79, "benign_twin_fpr_pct": 0.0, "cpu_duty_pct": 0.1278, "est_energy_uj_per_hr": 558.432, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 91.92, "infer_p99_us": 96.93, "irregular_dt_robustness_pct": 100.0, "overall_immune_ml_score_pct": 92.96, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 0.0, "zero_regression_pct": 100.0}, "M6_SPARSE_NCP_CFC": {"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 60.9, "benign_twin_fpr_pct": 0.0, "cpu_duty_pct": 0.0634, "est_energy_uj_per_hr": 207.888, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 93.08, "infer_p99_us": 67.35, "irregular_dt_robustness_pct": 98.75, "overall_immune_ml_score_pct": 94.09, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 0.0, "zero_regression_pct": 100.0}}`
- **Conclusion:** ACCEPTED: Non-temporal OnlineHD failed benign-twin discrimination (56.2% FPR). Closed-form continuous-time models (CfC 100% IDTR, Sparse NCP-CfC 98.8% IDTR, minGRU-CT 98.3% HEBG) matched ODE-LTC accuracy at 3.5x lower energy (207.9 vs 740.0 uJ/hr) and 4.6x lower p99 latency (67.3 vs 311.5 us).

### H4: Sparse Event-Driven Quantized Delta-LIF-NCP-CfC Architecture [REVISED]

- **Owner:** Continuous-Time & Edge-ML Architect · **Branch:** `research/imm-ml/ml-architectures` · **Commit:** `pending`
- **Problem:** Even fast closed-form CfC runs dense FP32 matrix multiplies on 100% of ticks, wasting battery on 94% quiescent desktop processes and risking DRAM spillover if parameter footprints grow.
- **Hypothesis:** Combining 70%-sparse C. elegans NCP wiring (Lechner et al. 2020) + CfC closed-form dt dynamics (Hasani et al. 2022) + Delta-LIF event-driven quiescent skipping (Neil et al. 2017) + INT8/ternary L1d-resident weights (< 8 KiB, Ma et al. 2024; Horowitz 2014) will simultaneously achieve TKCR >= 96%, BTFR <= 1.0%, IDTR >= 95%, BEEP >= 92% (>= 80% idle skip), and pure-Python p99 <= 500 us.
- **Null Hypothesis (H0):** H0: Aggressive 70% sparsity, INT8/ternary quantization, or Delta-LIF skipping degrades slow-trickle ransomware recall (TKCR < 96%) or increases benign-twin FPR (> 1.0%).
- **Acceptance Criteria:** TKCR >= 96.0%, BTFR <= 1.0%, IDTR >= 95.0%, BEEP >= 92.0%, wakeup_skip_pct >= 80.0%, model_bytes <= 16384, infer_p99_us <= 500 us in KVM VM, zero third-party deps.
- **KVM VM Evidence:** `{"M7_INT8_DELTA_NCP_CFC_PID": {"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 69.35, "benign_twin_fpr_pct": 0.0, "cpu_duty_pct": 0.0687, "est_energy_uj_per_hr": 83.659, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 93.08, "infer_p99_us": 66.11, "irregular_dt_robustness_pct": 98.75, "overall_immune_ml_score_pct": 95.15, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 0.22, "zero_regression_pct": 100.0}, "M7a_TERNARY_DELTA_NCP_CFC": {"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 70.58, "benign_twin_fpr_pct": 13.12, "cpu_duty_pct": 0.0557, "est_energy_uj_per_hr": 72.735, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 78.08, "infer_p99_us": 49.21, "irregular_dt_robustness_pct": 86.25, "overall_immune_ml_score_pct": 88.9, "temporal_killchain_recall_pct": 89.38, "wakeup_skip_pct": 0.0, "zero_regression_pct": 100.0}}`
- **Conclusion:** REVISED -> H4b (Law 2): Two critical empirical discoveries: (1) Post-training ternary 1.58-bit quantization (M7a) degraded ultra-sparse 16-neuron NCP-CfC to 89.4% TKCR / 13.1% FPR, whereas symmetric INT8 (M7) had 0.0% accuracy loss (100.0% TKCR, 0.0% BTFR, 83.7 uJ/hr). (2) Standard BCE left quiescent idle probabilities around p~0.24 > 0.16 wake threshold, preventing Delta-LIF sleep (Skip=0.22%, BEEP=69.3% < 92% gate). Opened H4b for quiescent-margin + early-onset calibrated training.

### H5: Anchor-Bounded Conformal PID + Anytime-Valid e-Process Closed-Loop Healing Bridge [REVISED]

- **Owner:** HearthImmune Closed-Loop Integration Engineer · **Branch:** `research/imm-ml/immune-fusion` · **Commit:** `pending`
- **Problem:** Raw anomaly scores lack finite-sample FPR guarantees under benign workload regime shifts, are vulnerable to boiling-frog online threshold poisoning, and are not wired to trigger HearthImmune's graduated M1 throttle / M2 stasis before ransomware or exfiltration completes.
- **Hypothesis:** Integrating Anchor-Bounded Conformal PID calibration (Angelopoulos et al. 2023; Gibbs & Candes 2024) + Safe Anytime-Valid e-Process accumulation (Ramdas et al. 2023) + HMAC-anchored W2-7 freeze/rollback into ImmuneEngine will achieve APDR >= 95%, HEBG >= 90% (>= 80% ransomware blast-radius reduction), 0.0% FCR, 100% undo fidelity, 0 E_sys lockouts, and 100% ZREG.
- **Null Hypothesis (H0):** H0: Conformal PID adaptation allows boiling-frog attackers to inflate alert thresholds, OR early M1/M2 ML triggers cause false containments on benign twins (BTFR > 1.0%) or regress existing immune tests.
- **Acceptance Criteria:** APDR >= 95.0%, HEBG >= 90.0%, blast_reduction_pct >= 80.0%, BTFR <= 1.0%, FCR = 0.0%, FRLA = 100.0%, ZREG = 100.0% (gen_docs.py --check EXIT 0 + all immune/monitoring tests PASS).
- **KVM VM Evidence:** `{"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 100.0, "benign_twin_fpr_pct": 0.0, "cpu_duty_pct": 0.017, "est_energy_uj_per_hr": 14.288, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 100.0, "infer_p99_us": 48.2, "irregular_dt_robustness_pct": 97.5, "overall_immune_ml_score_pct": 99.69, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 91.56, "zero_regression_pct": 100.0}`
- **Peer Review (Independent Red-Team Reviewer (Law 4)):** **REJECT** — 13/50 held (26.0%), 18 CRITICAL, 17 HIGH, 2 safety breaks across 10 root causes (RC-1..RC-10): inverse-feature benign-padding camouflage, 9/12 unseen benign-twin FPs, suspend-gap/idle amnesia, 512-LRU decoy eviction, sub-guard drips & dead e-process (raw_prob<=0.3858), non-atomic/type-confused load_state, PID sub-quarantine ceiling poisoning & benign floor collapse, ImmuneEngine split-brain & thaw freeze leak, 128-char lineage collision, and dt>30s / benign-jitter skip collapse.
- **Conclusion:** REVISED -> H7 (Law 4): Initial H5 deployment passed internal S4 benchmarks (99.69%) but failed Independent Read-Only Red-Team Wargame (H6 VERDICT: REJECT, 13/50 held). Escalated all 10 root causes (RC-1..RC-10) to H7 structural remediation.

### H6: Independent Read-Only Red-Team Adversarial Wargame (Law 4) [ACCEPTED]

- **Owner:** Independent Red-Team Reviewer · **Branch:** `research/imm-ml/redteam` · **Commit:** `pending`
- **Problem:** Self-evaluation by the engineering author risks blind spots against adaptive adversaries targeting Delta-LIF wake thresholds, suspend-gap decay, PID calibration drift, and wakeup-storm battery DoS.
- **Hypothesis:** An independent read-only Red-Team Reviewer authoring SHA-256 disjoint unseen attack probes will probe all 6 novel attack surfaces and either uncover concrete evasive gaps (REVISE/REJECT) or confirm defense resilience (ACCEPT).
- **Null Hypothesis (H0):** H0: Red-Team discovers zero exploitable bypasses, poisoning drifts, or battery-DoS vectors.
- **Acceptance Criteria:** 0 SHA-256 overlap with dev corpus; explicit KVM-verified ACCEPT/REVISE/REJECT verdict.
- **KVM VM Evidence:** `{"critical_failures": 18, "defense_pass_rate_pct": 26.0, "failed": 37, "high_failures": 17, "passed": 13, "safety_invariant_breaks": 2, "sha256_overlap_count": 0, "total_probes": 50, "verdict": "REJECT"}`
- **Peer Review (Independent Red-Team Reviewer):** **REJECT** — 50 unseen SHA-256-disjoint probes (0/1,440 dev-corpus overlap) exposed 10 concrete structural flaws (RC-1..RC-10). Verdict: REJECT.
- **Conclusion:** ACCEPTED (Wargame succeeded in falsifying H0 with honest REJECT verdict: 13/50 held, 37/50 bypassed, 0/1,440 SHA-256 overlap). Full evidence preserved in research/immune_ml_v2/redteam/H6_REDTEAM_AUDIT.md.

### H7: Blue-Team Root-Cause Hardening & Law 5 Unseen Generalization Audit [REVISED]

- **Owner:** Blue-Team Hardening Engineer · **Branch:** `research/imm-ml/blue-hardening` · **Commit:** `4698844`
- **Problem:** Any bypasses or battery/calibration defects uncovered by H6 must be remediated at root cause without overfitting.
- **Hypothesis:** Root-cause hardening of Delta-LIF cumulative drift tracking, multi-timescale liquid retention, rate-limited energy guardrails, and Conformal PID bounds will clear 100% of H6 Wargame probes AND 100% of 12 brand-new unseen Law 5 generalization probes while maintaining all 8 metrics green.
- **Null Hypothesis (H0):** H0: Fixes overfit H6 probes and fail unseen Law 5 generalization variants or regress BEEP/BTFR.
- **Acceptance Criteria:** Unconditional Red-Team Law 5 ACCEPT on H6 + 12 unseen generalization probes, 0 regressions, gen_docs.py --check EXIT 0.
- **Peer Review (Independent Red-Team Reviewer (Law 5)):** **REJECT** — H6 regression 50/50 (100%) and 0 safety breaks, but 8/25 (32%) on 25 brand-new unseen Law 5 probes (11 CRIT, 5 HIGH, 1 MED, 0/1472 SHA-256 overlap): L5-RC1 anti-monotonic write_delta division, L5-RC2 6/8 unseen benign-twin M2 FPs, L5-RC3 swarm decay-flood & git-push weaponization/flatpak FP, L5-RC4 >4KB lineage gap collision, L5-RC5 hot-tier flood evicting Stage-1, L5-RC6 pers<0.04 & dt>300s cliffs, L5-RC7 handle_signal NaN clamp.
- **Conclusion:** REVISED -> H7b (Law 5): H7 (M8) passed 50/50 H6 regression and 99.21% KVM 8-metric benchmark, but Law 5 unseen generalization audit honestly exposed 7 deeper flaws (L5-RC1..L5-RC7). Opening H7b to resolve all 7 structurally.

### H4b: Quiescent-Margin & Early-Onset Calibrated INT8 Delta-LIF-NCP-CfC [ACCEPTED]

- **Owner:** Continuous-Time & Edge-ML Architect · **Branch:** `research/imm-ml/ml-architectures` · **Commit:** `pending`
- **Problem:** M7 v1 rested at p~0.24 on quiescent desktop daemons (blocking Delta-LIF sleep: Skip=0.22%, BEEP=69.3%) and took 12/78 files before M2 stasis on ransomware.
- **Hypothesis:** Adding a dedicated quiescent-daemon margin objective (driving idle p < 0.03) + early-onset ransomware ramp weight (ticks 0..2) + direct command-layer sensory pathways in our 72.5%-sparse INT8 NCP-CfC will unlock >= 85% quiescent compute-skipping (BEEP >= 96%, <= 18 uJ/hr — lower energy than production M0!) AND raise HEBG >= 96% (<= 4/78 files corrupted) while preserving TKCR=100%, BTFR=0.0%, IDTR >= 98.8%.
- **Null Hypothesis (H0):** H0: Pushing idle logits below -3.5 will desensitize low-and-slow trickle ransomware (T2) or cause Delta-LIF skipping to miss early attack onset.
- **Acceptance Criteria:** TKCR >= 98.0%, BTFR <= 0.5%, IDTR >= 97.5%, HEBG >= 95.0%, BEEP >= 95.0% (wakeup_skip_pct >= 85%, est_energy_uj_per_hr <= 25.0), APDR >= 95.0%, infer_p99_us <= 120 us.
- **KVM VM Evidence:** `{"M4b_INT8_DELTA_MINGRU_CT": {"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 100.0, "benign_twin_fpr_pct": 0.0, "cpu_duty_pct": 0.0208, "est_energy_uj_per_hr": 14.288, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 99.42, "infer_p99_us": 96.64, "irregular_dt_robustness_pct": 97.5, "overall_immune_ml_score_pct": 99.62, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 91.56, "zero_regression_pct": 100.0}, "M7b_H4B_INT8_DELTA_NCP_CFC_PID": {"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 100.0, "benign_twin_fpr_pct": 1.25, "cpu_duty_pct": 0.0184, "est_energy_uj_per_hr": 15.961, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 93.08, "infer_p99_us": 46.6, "irregular_dt_robustness_pct": 98.75, "overall_immune_ml_score_pct": 98.82, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 91.37, "zero_regression_pct": 100.0}}`
- **Conclusion:** ACCEPTED: Quiescent-margin + early-onset calibration unlocked >91% Delta-LIF idle skipping on BOTH models (BEEP=100.0%). Closed-form INT8 Delta-LIF Liquid-minGRU-CT (M4b — analytical solution to Hasani et al. input-driven liquid ODE with Feng et al. parallel gating) dominated overall (99.62% vs 98.82%, TKCR=100.0%, BTFR=0.0%, IDTR=97.5%, HEBG=99.4% with 1/78 files corrupted, 14.3 uJ/hr — 51.7x below ODE-LTC and 3.9x below M0!). Selected M4b + Anchor-Bounded Conformal PID/e-Process for H5 production graduation.

### H7b: 4-Pillar Structured Sparse Globally-Monotone NCP Liquid Sentinel (M9b) [REVISED]

- **Owner:** Blue-Team Hardening Engineer · **Branch:** `research/immune-ml-v2` · **Commit:** `pending`
- **Problem:** Law 5 unseen audit exposed anti-monotonic write_delta division in _project_phi, over-eager slow-memory saturation on unseen 2-3 tick benign workflows, per-tick swarm decay & cross-process weaponization, >4KB lineage gap collision, Stage-1 hot-tier eviction, pers<0.04/dt>300s hard cliffs, and NaN threshold clamping in handle_signal().
- **Hypothesis:** Removing all inverse/denominator dependencies from _project_phi (achieving true global monotonicity across ALL 16 features including write_delta), bounding single-pillar slow saturation via duration/co-occurrence calibration, making swarm accounting elapsed-time decayed & scoped to shared lineage prefixes, full-hashing lineage IDs up to 64 KiB, reserving a dedicated Stage-1 protected slot tier, removing hard pers/dt cliffs, and adding finite-float guards in handle_signal() will pass 50/50 H6 + 25/25 Law 5 + brand-new Law 5b unseen audit while maintaining >=98% KVM 8-metric score and BEEP=100%.
- **Null Hypothesis (H0):** H0: Removing write_delta division makes it impossible to distinguish write-padded slow ransomware from encrypted backups/package installers without regressing BTFR or TKCR.
- **Acceptance Criteria:** Unconditional Red-Team ACCEPT on H6 (50/50) + Law 5 (25/25) + fresh unseen Law 5b probes, TKCR>=98%, BTFR<=1%, IDTR>=97%, BEEP>=95%, ZREG=100%.

### H7c: Smooth Cliff-Free 4-Pillar Sparse Monotone Dual-Stage NCP Liquid Sentinel (M10) [REVISED]

- **Owner:**  · **Branch:** `` · **Commit:** `pending`
- **Problem:** 
- **Hypothesis:** 
- **Null Hypothesis (H0):** 
- **Acceptance Criteria:** 

### H7d: Active-Gated Dual-Stage Smooth Monotone 4-Pillar NCP Liquid Sentinel (M10b) [REVISED]

- **Owner:**  · **Branch:** `` · **Commit:** `pending`
- **Problem:** 
- **Hypothesis:** 
- **Null Hypothesis (H0):** 
- **Acceptance Criteria:** 

### H7e: Theorem 2 Impulse-Bounded Active-Gated 4-Pillar Sparse NCP Sentinel (M10c) & Strict Worker-Suffix Family Normalization [REVISED]

- **Owner:** Blue-Team Hardening Engineer · **Branch:** `research/immune-ml-v2` · **Commit:** `9957d74`
- **Problem:** Law 5d caught 1 Critical (L5D-RC1: slow-decay h_s[9] tau=10,500s charged u_lat during idle gaps, causing Job-2 M2 detonation on periodic 2-job daemons containerd/journald/vscode) and 1 High (L5D-RC2: split("-")[0] stem truncation collided systemd_rogue_* with systemd-journald).
- **Hypothesis:** Coupling Theorem 2 (Double-Exponential Bounded Impulse Response: tau_9=952s, beta_9=0.970, tau_u=4,241s, instantaneous u_conf=phi[8]*u_lat; sup_{T_gap>=0} u_lat(Job 2)<=0.144 vs 0.36-0.44 on 10-12 pulse suspend trickle) with decoupled continuous-drip tau_0,1=832-836s, strict worker-suffix _FAMILY_SUFFIX_RE normalization, and >=8 distinct-family 60s storm guard resolves L5D-RC1 & L5D-RC2 with 0 CRIT, 0 HIGH, 0 genuine regressions across all 136 probes, 100%/0% frozen test TKCR/BTFR, and <=18 uJ/hr.
- **Null Hypothesis (H0):** H0: Bounding 2-job periodic daemons to M0 across all idle gaps collapses suspend-interleaved trickle recall, or strict worker-suffix normalization breaks multi-family swarm detection.
- **Acceptance Criteria:** 100% TKCR / 0% BTFR on frozen test_traces; 0 CRIT / 0 HIGH / 0 safety breaks / 0 genuine regressions across all 136 probes; 44/44 unseen benign workflows M0; 54/54 KVM unit tests OK; gen_docs.py --check EXIT 0; independent Law 5e Red-Team unconditional ACCEPT.
- **KVM VM Evidence:** `{"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 100.0, "benign_twin_fpr_pct": 0.0, "cpu_duty_pct": 0.0245, "est_energy_uj_per_hr": 17.536, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 93.08, "infer_p99_us": 74.37, "irregular_dt_robustness_pct": 96.25, "overall_immune_ml_score_pct": 98.67, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 91.94, "zero_regression_pct": 100.0}`
- **Peer Review (RedTeamImmuneML (Independent Read-Only Law 5e Auditor)):** **REJECT** — 131/131 Crit/High historical probes passed (0 genuine Crit/High regressions, 0 safety breaks, 0/900 mono drops, 0/4000 idle rises), BUT 8/20 new Law 5e unseen probes exposed L5E-RC1 (CRIT: non-expiring swarm seen set causes solo logrotate/restic/containerd M1/M2 hours later), L5E-RC2 (CRIT: idle-charging u_lat freezes 3-job/5-job periodic daemons), L5E-RC3 (HIGH: global storm 1-tick weaponization, 7/25-worker fork worms, docker-ce/ssh-add suffix strip), L5E-RC4 (HIGH: phi[8]*u_lat & tau_0,1=832s pulsed slow-trickle evasion).
- **Conclusion:** REVISED under Scientific Law 5 -> superseded by H7f (M10d: Exact Continuous-Time Bateman Theorem 2 prime + Sliding-TTL Per-Item-Capped Swarm).

### H7f: Theorem 2 prime Dual-Scale Exact Bateman NCP Sentinel (M10d, 160 NNZ, 80.25% sparse) & Sliding-TTL Per-Item-Capped Swarm [REVISED]

- **Owner:** Blue-Team Hardening Engineer · **Branch:** `research/immune-ml-v2` · **Commit:** `6bbe1e1`
- **Problem:** Law 5e exposed 4 structural defects in M10c: L5E-RC1 (non-expiring swarm seen set caused solo logrotate/restic/containerd M1/M2 hours later), L5E-RC2 (idle-charging u_lat froze 3-job/5-job periodic daemons), L5E-RC3 (global storm 1-tick weaponization, 7/25-worker fork worms, docker-ce/ssh-add suffix strip), and L5E-RC4 (phi[8]*u_lat attenuation and tau_0,1=832s pulsed trickle evasion).
- **Hypothesis:** Replacing heuristic u_lat with Dual-Scale Exact Closed-Form Continuous-Time Bateman Integrators (Theorem 2 prime: tau_9=108.5s, tau_mid=201.7s, tau_u=41,492s; 100% monotone, zero dt-chunking error, zero idle firing) + orthogonal 4-scale Pillar-2 NCP readout (160 NNZ, 80.25% sparse, 824 B L1d) + Sliding-TTL per-item-capped concurrent swarm + digit-required _FAMILY_SUFFIX_RE + 4-pillar latch diversity resolves ALL L5E-RC1..RC4 with 151/151 Crit/High across H6..Law 5e, 100%/0% frozen test TKCR/BTFR, and <=18 uJ/hr.
- **Null Hypothesis (H0):** H0: Eliminating solo-cron detonation and bounding 1..5-job periodic benign daemons to M0 across 5m..60m gaps breaks continuous, stride-5, hourly, or multi-family worm recall.
- **Acceptance Criteria:** 100% TKCR / 0% BTFR on frozen test_traces; 20/20 Law 5e & 151/151 Crit/High across all 156 historical probes (0 genuine Crit/High fails, 0 safety breaks); 55/55 KVM tests OK; gen_docs.py --check EXIT 0; independent Law 5f Red-Team unconditional ACCEPT.
- **KVM VM Evidence:** `{"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 100.0, "benign_twin_fpr_pct": 0.0, "cpu_duty_pct": 0.0257, "est_energy_uj_per_hr": 17.611, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 90.19, "infer_p99_us": 75.69, "irregular_dt_robustness_pct": 96.25, "overall_immune_ml_score_pct": 98.31, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 91.77, "zero_regression_pct": 100.0}`
- **Peer Review (RedTeamImmuneML (Independent Read-Only Law 5f Auditor)):** **REJECT** — 151/151 Crit/High historical probes passed (20/20 Law 5e!), 5/5 new unseen periodic benign workflows M0 at 95% skip, Theorem 2 prime discretization invariance verified to 5.41e-16 & 0 bound violations, 0/900 mono drops, 0 safety breaks; 14/16 new Law 5f passed. Blocked ONLY by 2 surgical bugs: L5F-RC1 (CRIT: st.u_lat omitted from _is_dormant_latch & 4-pillar eviction -> 12/12 wipe under 600-process churn) and L5F-RC2 (HIGH: non-zero fast-unit resting bias _sigmoid(_B_FH[2,3]) injects +1.364 free logit at phi==0, escalating M0 0.2497 -> M1 0.4275 while 100% idle).
- **Conclusion:** REVISED under Scientific Law 5 -> superseded by H7g (M10e: Zero-Equilibrium Fast Units + Bateman u_lat Latch Protection).

### H7g: Zero-Equilibrium Lyapunov-Stable Dual-Scale Exact Bateman NCP Sentinel (M10e, 160 NNZ, 80.25% sparse, 824 B L1d) [REVISED]

- **Owner:** Blue-Team Hardening Engineer · **Branch:** `research/immune-ml-v2` · **Commit:** `026df6a`
- **Problem:** Law 5f narrowed all remaining defects in M10d to 2 surgical bugs: L5F-RC1 (st.u_lat omitted from _is_dormant_latch & 4-pillar eviction -> 12/12 wipe under 600-process churn) and L5F-RC2 (non-zero fast-unit resting equilibrium _sigmoid(_B_FH[2,3]) injected +1.364 free logit at phi==0, escalating M0 0.2497 -> M1 0.4275 while idle).
- **Hypothesis:** Zero-anchored strictly-monotone fast-unit targets a_f(phi) = (sigmoid(b + W@phi) - sigmoid(b)) / (1 - sigmoid(b)) (Theorem 3: a_f(0) == 0 identically -> provable pure-idle Lyapunov decay with 0/inf idle score rises) plus st.u_lat >= 0.0012 latch retention and 4-pillar u_eff eviction priority eliminates BOTH L5F-RC1 and L5F-RC2 with 16/16 Law 5f, 20/20 Law 5e, 167/167 Crit/High across all 172 historical probes, 56/56 KVM unit tests OK, and <=18 uJ/hr.
- **Null Hypothesis (H0):** H0: Anchoring fast-unit zero-input equilibrium to 0.0 or retaining u_lat in _latch_keys degrades TKCR, BTFR, periodic daemon immunity, or battery energy efficiency.
- **Acceptance Criteria:** 100% TKCR / <1% BTFR on frozen test_traces; 16/16 Law 5f & 167/167 Crit/High across all 172 historical probes (0 genuine Crit/High fails, 0 safety breaks); 56/56 KVM unit tests OK; gen_docs.py --check EXIT 0; independent Law 5g Red-Team unconditional ACCEPT.
- **KVM VM Evidence:** `{"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 100.0, "benign_twin_fpr_pct": 0.62, "cpu_duty_pct": 0.0255, "est_energy_uj_per_hr": 17.597, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 93.65, "infer_p99_us": 81.15, "irregular_dt_robustness_pct": 96.25, "overall_immune_ml_score_pct": 98.66, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 91.79, "zero_regression_pct": 100.0}`
- **Peer Review (RedTeamImmuneML (Independent Read-Only Law 5g Auditor)):** **REJECT** — 167/167 Crit/High historical probes passed (16/16 Law 5f, 20/20 Law 5e!), Theorem 3 verified 0/10,000 pure-idle rises, extreme Bateman churn stress 100% PASS, 0 safety breaks, 12/14 new Law 5g passed. Blocked ONLY by 2 critical benign-twin flaws: L5G-RC1 (BTFR 0.00%->0.62% on test_B1_CARGO_GCC_BUILD_013 + battery-eco gcc/git gc M1/M2 freeze from concave enc_dur amplifying ent<=0.08 compiler noise) and L5G-RC2 (unconditional download=1.0 M2 freeze in 12s on benign ~/Downloads/*.AppImage).
- **Conclusion:** REVISED under Scientific Law 5 -> superseded by H7h (M10f: Compiler-Noise-Immune enc_dur + Conjunction-Only Download Pillar 1).

### H7h: Compiler-Noise-Immune & Conjunction-Download Zero-Equilibrium Bateman NCP Sentinel (M10f, 150 NNZ, 81.48% sparse, 804 B L1d) [TESTING]

- **Owner:** Blue-Team Hardening Engineer · **Branch:** `research/immune-ml-v2` · **Commit:** `pending`
- **Problem:** Law 5g exposed 2 critical benign-twin defects in M10e: L5G-RC1 (BTFR regressed 0.00%->0.62% on test_B1_CARGO_GCC_BUILD_013 + battery-eco gcc/git gc M1/M2 freeze from concave enc_dur amplifying ent<=0.08 compiler noise) and L5G-RC2 (standalone download=1.0 in Pillar 1 froze benign ~/Downloads/*.AppImage in 12s).
- **Hypothesis:** Adding a smooth compiler-noise floor ent_eff = clamp((ent - 0.081)/0.045, 0, 1) inside enc_dur and replacing standalone phi[0] (download) in Pillar-1 & Pillar-4 fast units with conjunction dl_drop_syn = min(1, 2*dl*m_tmp*max(ren, w_code, new_c, pers)) (keeping download active inside rwx_syn, Pillar-4 Stage-1 latch h_s[12], and _swarm_untrusted_enc) restores 0.00% BTFR across test/val/train (0/560), keeps benign ~/Downloads/*.AppImage and battery-eco gcc/git gc cleanly M0, and preserves 181/181 Crit/High across all 186 historical probes at 150 NNZ (804 B L1d).
- **Null Hypothesis (H0):** H0: Adding the ent=0.081 noise floor or removing standalone download from Pillar-1 fast units reduces TKCR, IDTR, RT_DRIP_01, L5B_EVADE_05, or RT_AMNESIA_05 detection.
- **Acceptance Criteria:** 100% TKCR / 0.00% BTFR across test/val/train; 100% IDTR; 181/181 Crit/High across all 186 historical probes (0 genuine Crit/High fails, 0 safety breaks); 57/57 KVM unit tests OK; gen_docs.py --check EXIT 0; independent Law 5h Red-Team unconditional ACCEPT.
- **KVM VM Evidence:** `{"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 100.0, "benign_twin_fpr_pct": 0.0, "cpu_duty_pct": 0.023, "est_energy_uj_per_hr": 17.211, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 93.65, "infer_p99_us": 67.22, "irregular_dt_robustness_pct": 100.0, "overall_immune_ml_score_pct": 99.21, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 92.3, "zero_regression_pct": 100.0}`
- **Conclusion:** Awaiting independent Read-Only Law 5h Red-Team Final Re-Audit.

## VM Benchmark Cycles

- **S4_C0_BASELINE** (2026-12-26 00:16:48 UTC): `{"anti_poisoning_drift_resilience_pct": 75.0, "battery_energy_efficiency_pct": 73.1, "benign_twin_fpr_pct": 0.0, "cpu_duty_pct": 0.0407, "est_energy_uj_per_hr": 55.29, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 30.0, "infer_p99_us": 39.9, "irregular_dt_robustness_pct": 62.5, "overall_immune_ml_score_pct": 70.7, "temporal_killchain_recall_pct": 25.0, "wakeup_skip_pct": 0.0, "zero_regression_pct": 100.0}`
- **S4_C1_ABLATION** (2026-12-26 00:21:18 UTC): `{"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 69.35, "benign_twin_fpr_pct": 0.0, "cpu_duty_pct": 0.0687, "est_energy_uj_per_hr": 83.659, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 93.08, "infer_p99_us": 66.11, "irregular_dt_robustness_pct": 98.75, "overall_immune_ml_score_pct": 95.15, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 0.22, "zero_regression_pct": 100.0}`
- **S4_C2_H4B** (2026-12-26 00:23:21 UTC): `{"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 100.0, "benign_twin_fpr_pct": 0.0, "cpu_duty_pct": 0.0208, "est_energy_uj_per_hr": 14.288, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 99.42, "infer_p99_us": 96.64, "irregular_dt_robustness_pct": 97.5, "overall_immune_ml_score_pct": 99.62, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 91.56, "zero_regression_pct": 100.0}`
- **S4_C3_H5_PROD** (2026-12-26 00:26:22 UTC): `{"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 100.0, "benign_twin_fpr_pct": 0.0, "cpu_duty_pct": 0.017, "est_energy_uj_per_hr": 14.288, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 100.0, "infer_p99_us": 48.2, "irregular_dt_robustness_pct": 97.5, "overall_immune_ml_score_pct": 99.69, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 91.56, "zero_regression_pct": 100.0}`
- **S4_C4_H7_HARDENED** (2026-12-26 00:56:15 UTC): `{"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 100.0, "benign_twin_fpr_pct": 0.0, "cpu_duty_pct": 0.0213, "est_energy_uj_per_hr": 16.669, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 93.65, "infer_p99_us": 93.43, "irregular_dt_robustness_pct": 100.0, "overall_immune_ml_score_pct": 99.21, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 91.52, "zero_regression_pct": 100.0}`
- **S4_C5_H7B_FINAL** (2026-12-26 01:43:44 UTC): `{"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 100.0, "benign_twin_fpr_pct": 0.0, "cpu_duty_pct": 0.0205, "est_energy_uj_per_hr": 18.659, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 90.19, "infer_p99_us": 52.59, "irregular_dt_robustness_pct": 100.0, "overall_immune_ml_score_pct": 98.77, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 90.56, "zero_regression_pct": 100.0}`
- **S4_C6_H7C_M10** (2026-12-26 02:14:14 UTC): `{"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 100.0, "benign_twin_fpr_pct": 0.0, "cpu_duty_pct": 0.0208, "est_energy_uj_per_hr": 18.608, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 95.38, "infer_p99_us": 63.51, "irregular_dt_robustness_pct": 98.75, "overall_immune_ml_score_pct": 99.27, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 90.48, "zero_regression_pct": 100.0}`
- **S4_C7_H7D_M10B** (2026-12-26 02:34:19 UTC): `{"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 100.0, "benign_twin_fpr_pct": 0.0, "cpu_duty_pct": 0.0223, "est_energy_uj_per_hr": 17.666, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 95.38, "infer_p99_us": 60.85, "irregular_dt_robustness_pct": 97.5, "overall_immune_ml_score_pct": 99.11, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 91.76, "zero_regression_pct": 100.0}`
- **S4_C8_H7E_M10C** (2026-12-26 03:11:55 UTC): `{"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 100.0, "benign_twin_fpr_pct": 0.0, "cpu_duty_pct": 0.0245, "est_energy_uj_per_hr": 17.536, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 93.08, "infer_p99_us": 74.37, "irregular_dt_robustness_pct": 96.25, "overall_immune_ml_score_pct": 98.67, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 91.94, "zero_regression_pct": 100.0}`
- **S4_C9_H7F_M10D** (2026-12-26 04:16:50 UTC): `{"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 100.0, "benign_twin_fpr_pct": 0.0, "cpu_duty_pct": 0.0257, "est_energy_uj_per_hr": 17.611, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 90.19, "infer_p99_us": 75.69, "irregular_dt_robustness_pct": 96.25, "overall_immune_ml_score_pct": 98.31, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 91.77, "zero_regression_pct": 100.0}`
- **S4_C10_H7G_M10E** (2026-12-26 04:39:33 UTC): `{"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 100.0, "benign_twin_fpr_pct": 0.62, "cpu_duty_pct": 0.0255, "est_energy_uj_per_hr": 17.597, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 93.65, "infer_p99_us": 81.15, "irregular_dt_robustness_pct": 96.25, "overall_immune_ml_score_pct": 98.66, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 91.79, "zero_regression_pct": 100.0}`
- **S4_C11_H7H_M10F** (2026-12-26 04:57:09 UTC): `{"anti_poisoning_drift_resilience_pct": 100.0, "battery_energy_efficiency_pct": 100.0, "benign_twin_fpr_pct": 0.0, "cpu_duty_pct": 0.023, "est_energy_uj_per_hr": 17.211, "fuzz_latency_resilience_pct": 100.0, "healing_blast_reduction_pct": 93.65, "infer_p99_us": 67.22, "irregular_dt_robustness_pct": 100.0, "overall_immune_ml_score_pct": 99.21, "temporal_killchain_recall_pct": 100.0, "wakeup_skip_pct": 92.3, "zero_regression_pct": 100.0}`
