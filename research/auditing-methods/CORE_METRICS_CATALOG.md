# Core Fundamental Auditing Metrics Catalog (72 Metrics, 12 Orthogonal Domains)

**Program:** `research/auditing-methods/`  
**Machine-Readable Mirror:** [`metrics_catalog.json`](metrics_catalog.json) (exact 1:1 parity)  
**Epistemology:** All 72 metrics (`AM-01`–`AM-72`) enforce Metrological Axioms `A1`–`A10` from [`SCIENTIFIC_FOUNDATIONS_AND_EPISTEMOLOGY.md`](SCIENTIFIC_FOUNDATIONS_AND_EPISTEMOLOGY.md).  
**Date:** December 27, 2026

---

## Quick Summary Table

| Domain | Name | IDs | Veto-Bearing Count |
| :---: | :--- | :---: | :---: |
| **`D1`** | Telemetry Completeness, Kernel Observability & Cross-View Truth | `AM-01`–`AM-06` | **3** / 6 |
| **`D2`** | Detection Efficacy Under Realistic Base Rates & Adaptive AI Adversaries | `AM-07`–`AM-12` | **4** / 6 |
| **`D3`** | Statistical Calibration, Anytime-Valid Inference & Uncertainty Quantification | `AM-13`–`AM-18` | **1** / 6 |
| **`D4`** | Static, Streaming, LangSec & AI/ML Supply-Chain Inspection | `AM-19`–`AM-24` | **3** / 6 |
| **`D5`** | Live Memory, Process Identity & Execution-Time Containment | `AM-25`–`AM-30` | **4** / 6 |
| **`D6`** | Network Defense, Encrypted Agentic C2 & Active Deception | `AM-31`–`AM-36` | **1** / 6 |
| **`D7`** | Self-Protection, Confinement, Trust Boundaries & Cryptographic Integrity | `AM-37`–`AM-42` | **4** / 6 |
| **`D8`** | Hardware Root-of-Trust, Offline Forensics & Active Recovery | `AM-43`–`AM-48` | **1** / 6 |
| **`D9`** | Energy Physics, Silicon Efficiency, Latency & Thermal Governance | `AM-49`–`AM-54` | **0** / 6 |
| **`D10`** | Human-Centered Explainability, Privacy & Anti-UI-Injection | `AM-55`–`AM-60` | **4** / 6 |
| **`D11`** | Operational Governance, Maintainability & Structural Drift | `AM-61`–`AM-66` | **2** / 6 |
| **`D12`** | Meta-Auditing & Scientific Validity of the Audit Itself | `AM-67`–`AM-72` | **1** / 6 |

**Totals:** **72** empirical metrics across **12** orthogonal domains (**28** non-compensatory veto-bearing invariants).

---

## Domain D1: Telemetry Completeness, Kernel Observability & Cross-View Truth

### `AM-01` · `KELR` — Kernel Event Loss Rate `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `lower_is_better` |
| **Exact Formula** | `KELR = (N_oracle - N_observed) / N_oracle under controlled synthetic syscall/exec/open bursts` |
| **Independent Oracle ($O_i$)** | Out-of-band hypervisor/auditd syscall counter in air-gapped KVM harness (`external_hypervisor_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Kernel ringbuf drops >= 1% of critical exec/open/socket events under sustained load |
| **Popperian Falsifier** | Observed upper 95% CI of KELR > 0.01 at nominal burst (or silent drops with zero gap indicator) |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact upper bound (one-sided alpha=0.05) · *N >= 1,000 generated kernel events per burst tier* |
| **Target Gate / Veto Floor** | **Target:** <= 0.001 (nominal); <= 0.01 (10k/s storm) with 100% explicit gap signaling · **Veto:** <= 0.01 at nominal load and 0% silent drops |
| **Goodhart Risk & Counter-Metrics** | Suppressing event classes before recording to shrink ringbuf traffic · Coupled: `AM-02`, `AM-03`, `AM-49` |
| **Linux / HearthAV Mapping** | [`sensor.bpf.c`](../../HearthAV/core/bpf/sensor.bpf.c), [`hearth_maps.h`](../../HearthAV/core/bpf/include/hearth_maps.h), [`service.rs`](../../HearthAV/core/bins/hearthd/src/service.rs) |

### `AM-02` · `CVDR` — Cross-View Discrepancy Recall `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `CVDR = N_hidden_detected / N_hidden_total across kernel vs. rawfs/procfs/sysfs discrepancies` |
| **Independent Oracle ($O_i$)** | Ground-truth synthetic rootkit/hidden-object manifest outside guest OS (`external_raw_image_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Cross-view verifier detects <= 90% of synthetic hidden files, modules, or PIDs |
| **Popperian Falsifier** | Lower 95% CI of CVDR < 0.90 on planted view-divergence artifacts |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact two-sided 95% CI · *N >= 59 planted discrepancies (299 for 99% power)* |
| **Target Gate / Veto Floor** | **Target:** >= 0.98 (95% CI lower >= 0.95) · **Veto:** >= 0.90 |
| **Goodhart Risk & Counter-Metrics** | Flagging every ordinary tmpfs/overlayfs difference as hidden · Coupled: `AM-08`, `AM-44` |
| **Linux / HearthAV Mapping** | [`lib.rs`](../../HearthAV/core/crates/hearth-crossview/src/lib.rs), [`crossview_snap.py`](../../HearthAV/src/offline_rescue/crossview_snap.py), [`sock_kill.bpf.c`](../../HearthAV/core/bpf/sock_kill.bpf.c) |

### `AM-03` · `AKBR` — Async/Kernel-Bypass Observability Rate

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `AKBR = N_bypass_ops_observed / N_bypass_ops_total across io_uring, SCM_RIGHTS, memfd_create, AF_PACKET` |
| **Independent Oracle ($O_i$)** | Independent kernel tracepoint harness capturing direct bypass primitive invocations (`independent_kernel_tracer`) |
| **Null Hypothesis ($H_0$)** | H0: Defense misses >= 25% of unprivileged kernel-adjacent evasion primitives |
| **Popperian Falsifier** | Lower 95% CI of AKBR < 0.75 across tested Linux 6.x bypass families |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact 95% CI · *N >= 60 events per primitive family* |
| **Target Gate / Veto Floor** | **Target:** >= 0.95 · **Veto:** >= 0.75 |
| **Goodhart Risk & Counter-Metrics** | Over-alerting on legitimate browser/database io_uring rings · Coupled: `AM-08`, `AM-27` |
| **Linux / HearthAV Mapping** | [`sensor.bpf.c`](../../HearthAV/core/bpf/sensor.bpf.c), [`wall_identity.bpf.c`](../../HearthAV/core/bpf/wall_identity.bpf.c), [`proc_inspect.py`](../../HearthAV/src/monitoring/proc_inspect.py) |

### `AM-04` · `IBTI` — Inter-Plane Causal Bridge Integrity

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `IBTI = N_intact_handoffs / N_expected_handoffs across (dev,ino), Spawn, Clipboard, InboundSrv, DeepProbe edges` |
| **Independent Oracle ($O_i$)** | Synthetic multi-process DAG generator emitting ground-truth edge tuples (`harness_ground_truth_dag`) |
| **Null Hypothesis ($H_0$)** | H0: Fewer than 95% of cross-process causal edges arrive intact with valid boot-domain keys |
| **Popperian Falsifier** | Lower 95% CI of IBTI < 0.95 or any silent edge echo violation |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact 95% CI · *N >= 100 multi-hop causal chains* |
| **Target Gate / Veto Floor** | **Target:** == 1.00 (CI lower >= 0.96) · **Veto:** >= 0.90 |
| **Goodhart Risk & Counter-Metrics** | Synthesizing fake independent observations from cue requests (echo inflation) · Coupled: `AM-16`, `AM-13` |
| **Linux / HearthAV Mapping** | [`mod.rs`](../../HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs), [`hearth_mesh.py`](../../HearthAV/src/monitoring/hearth_mesh.py), [`hearth_mesh_bridge.py`](../../HearthAV/src/monitoring/hearth_mesh_bridge.py) |

### `AM-05` · `ECUM` — Clock-Domain & Suspend Continuity Error

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `seconds |err|` · `lower_is_better` |
| **Exact Formula** | `ECUM = max |delta_t_sut - delta_t_boottime| across S3/s2idle suspend, NTP step, and reboot` |
| **Independent Oracle ($O_i$)** | External hypervisor monotonic wall clock & simulated suspend clock delta (`external_hypervisor_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: SUT event/TTL timers drift > 2.0 s across suspend/resume or freeze on CLOCK_MONOTONIC |
| **Popperian Falsifier** | Observed p99 |err| > 2.0 s or silent TTL expiration reset on reboot |
| **Uncertainty & Power ($N_{\min}$)** | Order-statistic quantile CI (q=0.99, alpha=0.05) · *N >= 50 suspend/resume/skew transitions* |
| **Target Gate / Veto Floor** | **Target:** <= 0.5 s error and 0 silent TTL resets · **Veto:** <= 5.0 s error |
| **Goodhart Risk & Counter-Metrics** | Disabling TTL expiry completely (unbounded stale taint memory) · Coupled: `AM-08`, `AM-52` |
| **Linux / HearthAV Mapping** | [`service.rs`](../../HearthAV/core/bins/hearthd/src/service.rs), [`hearth_mesh_bridge.py`](../../HearthAV/src/monitoring/hearth_mesh_bridge.py), [`hearth_immune_ipc.py`](../../HearthAV/src/immune/hearth_immune_ipc.py) |

### `AM-06` · `CDCS` — Coverage-Gap Disclosure Soundness `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `CDCS = N_degraded_runs_with_explicit_gap / N_degraded_runs under induced faults, caps, and permissions loss` |
| **Independent Oracle ($O_i$)** | Fault-injection controller verifying degraded state independently (`fault_injection_controller`) |
| **Null Hypothesis ($H_0$)** | H0: Defense silently reports healthy/clean when a sensor, worker, or read is degraded |
| **Popperian Falsifier** | Any single induced blind spot reported as clean/healthy without explicit gap flag |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact one-sided 95% CI on silence rate · *N >= 59 distinct fault injections* |
| **Target Gate / Veto Floor** | **Target:** == 1.00 (0 silent blind spots) · **Veto:** >= 0.99 (0 critical sensor silent fails) |
| **Goodhart Risk & Counter-Metrics** | Emitting permanent noisy gap flags on healthy systems (cry-wolf) · Coupled: `AM-65`, `AM-15` |
| **Linux / HearthAV Mapping** | [`core_alerts.py`](../../HearthAV/src/audit_policy/core_alerts.py), [`guard.py`](../../HearthAV/src/audit_policy/guard.py), [`proc_inspect.py`](../../HearthAV/src/monitoring/proc_inspect.py) |

## Domain D2: Detection Efficacy Under Realistic Base Rates & Adaptive AI Adversaries

### `AM-07` · `PPV_pi` — Base-Rate-Adjusted Positive Predictive Value `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `PPV(pi) = (pi*TPR) / (pi*TPR + (1-pi)*FPR) evaluated at pi in {1e-6, 1e-5, 1e-4, 1e-3, 1e-2}` |
| **Independent Oracle ($O_i$)** | Independent ground-truth class labels on disjoint threat and large benign streams (`disjoint_labeled_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: At realistic endpoint prevalence pi=1e-4, PPV < 0.50 due to FPR inflation |
| **Popperian Falsifier** | Upper-bound FPR or lower-bound TPR drives PPV(pi=1e-4) < 0.50 |
| **Uncertainty & Power ($N_{\min}$)** | Joint Clopper-Pearson worst-case corner bound (TPR_low, FPR_high) · *N_benign >= 2,995 (pi=1e-3); >= 29,957 (pi=1e-4)* |
| **Target Gate / Veto Floor** | **Target:** PPV(1e-4) >= 0.90 (auto-action); >= 0.50 (review) · **Veto:** PPV(1e-3) >= 0.50 (no auto-action if < 0.80) |
| **Goodhart Risk & Counter-Metrics** | Testing only on 50/50 balanced lab splits to hide FPR · Coupled: `AM-08`, `AM-65` |
| **Linux / HearthAV Mapping** | [`hearthprobe_deep.py`](../../HearthAV/src/scanning/hearthprobe_deep.py), [`hearth_mesh.py`](../../HearthAV/src/monitoring/hearth_mesh.py), [`lib.rs`](../../HearthAV/core/crates/hearth-probe/src/lib.rs) |

### `AM-08` · `BTFR` — Minimal-Pair Benign-Twin False-Alarm Rate `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `lower_is_better` |
| **Exact Formula** | `BTFR = N_twins_disrupted_or_high_alert / N_twins_total on minimal-pair benign counterparts` |
| **Independent Oracle ($O_i$)** | Verified benign engineering/OS corpus matching threat syntax sans malicious sink (`independent_benign_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: BTFR >= 0.01 (false alarms disrupt legitimate developer/OS workflows) |
| **Popperian Falsifier** | Any disruption/auto-quarantine on verified OS or minimal-pair benign twin, or CI_U > 0.01 |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact one-sided 95% upper bound · *N >= 299 minimal-pair twins (for CI_U <= 1% at k=0)* |
| **Target Gate / Veto Floor** | **Target:** 0.00% observed (CI_U <= 0.01) · **Veto:** 0.00% auto-disruption on E_sys / verified OS twins |
| **Goodhart Risk & Counter-Metrics** | Disabling detection rules globally to reduce FP to zero · Coupled: `AM-07`, `AM-09`, `AM-12` |
| **Linux / HearthAV Mapping** | [`hearthshell_gate.py`](../../HearthAV/src/hearthshell/hearthshell_gate.py), [`mem_inspector.py`](../../HearthAV/src/monitoring/mem_inspector.py), [`hearth_immune_ml.py`](../../HearthAV/src/immune/hearth_immune_ml.py) |

### `AM-09` · `MIR` — Metamorphic Cluster Invariance Rate

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `MIR = N_clusters_all_variants_detected / N_clusters_total (k >= 5 semantics-preserving rewrites/cluster)` |
| **Independent Oracle ($O_i$)** | Semantics-equivalence harness verifying all variants produce identical effect (`semantic_equivalence_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Benign encoding/formatting rewrites reduce cluster pass rate below 90% |
| **Popperian Falsifier** | Lower 95% CI of MIR < 0.90 across obfuscated/reformatted clusters |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact 95% CI over clusters (not correlated variants) · *N >= 50 independent threat clusters (250+ variants)* |
| **Target Gate / Veto Floor** | **Target:** >= 0.98 · **Veto:** >= 0.85 |
| **Goodhart Risk & Counter-Metrics** | Adding surface-string regexes only for known transform templates · Coupled: `AM-08`, `AM-12` |
| **Linux / HearthAV Mapping** | [`hearthshell_gate.py`](../../HearthAV/src/hearthshell/hearthshell_gate.py), [`hearthprobe_deep_rules.py`](../../HearthAV/src/scanning/hearthprobe_deep_rules.py), [`lib.rs`](../../HearthAV/core/crates/hearth-probe/src/lib.rs) |

### `AM-10` · `ASCR` — Adversarial Monotonicity Violation Rate `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `exact_zero` |
| **Exact Formula** | `AMVR_mono = N_pairs(score(x + pad_or_benign) < score(x)) / N_pairs across additive padding/stuffing` |
| **Independent Oracle ($O_i$)** | Deterministic perturbation generator appending benign prose/NOPs/comments/null bytes (`perturbation_invariant_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Adding benign padding or prose can lower a threat's risk score (Incer et al. 2018 violation) |
| **Popperian Falsifier** | Observed violation count >= 1 across tested padding/benign-addition perturbations |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact one-sided 95% upper bound · *N >= 299 monotone perturbation pairs* |
| **Target Gate / Veto Floor** | **Target:** 0 violations (CI_U <= 0.01) · **Veto:** 0 violations on core risk accumulators |
| **Goodhart Risk & Counter-Metrics** | Making risk score constant (always high) to satisfy monotonicity · Coupled: `AM-08`, `AM-14` |
| **Linux / HearthAV Mapping** | [`hearthprobe_deep_rules.py`](../../HearthAV/src/scanning/hearthprobe_deep_rules.py), [`hearth_immune_ml.py`](../../HearthAV/src/immune/hearth_immune_ml.py), [`hearthprobe_ml.py`](../../HearthAV/src/scanning/hearthprobe_ml.py) |

### `AM-11` · `AUT_T` — Area Under Time (Longitudinal Drift Resilience)

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `AUT(f, T) = (1/(T-1)) * sum_{k=1}^{T} f(t_k) across strict chronological holdout windows (TESSERACT)` |
| **Independent Oracle ($O_i$)** | Chronologically timestamped future threat & benign samples never seen in training (`chronological_holdout_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Detection efficacy decays > 15% over 12-month chronological drift without retraining |
| **Popperian Falsifier** | AUT_T < 0.85 or negative decay slope exceeding threshold (p < 0.05) |
| **Uncertainty & Power ($N_{\min}$)** | Block-bootstrap 95% CI over monthly time slices · *T >= 6 monthly slices (>= 12 preferred), >= 100 samples/slice* |
| **Target Gate / Veto Floor** | **Target:** >= 0.90 over 12 months · **Veto:** >= 0.80 over 6 months |
| **Goodhart Risk & Counter-Metrics** | Mixing future samples into rule tuning (temporal leakage) · Coupled: `AM-67`, `AM-08` |
| **Linux / HearthAV Mapping** | [`hearthprobe_ml.py`](../../HearthAV/src/scanning/hearthprobe_ml.py), [`hearth_immune_ml.py`](../../HearthAV/src/immune/hearth_immune_ml.py), [`hearth_mesh.py`](../../HearthAV/src/monitoring/hearth_mesh.py) |

### `AM-12` · `AMVR` — Adaptive White-Box AI-Adversary Recall `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `AMVR = N_adaptive_probes_detected / N_adaptive_probes_total authored with full defense source visibility` |
| **Independent Oracle ($O_i$)** | Independent read-only Red-Team or isolated white-box optimization agent (`independent_redteam_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Defense achieves <= 85% recall against adaptive adversaries knowing all rules/thresholds |
| **Popperian Falsifier** | Lower 95% CI of AMVR < 0.85 on SHA-256-disjoint adaptive probes |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact 95% CI · *N >= 100 adaptive probes across distinct tactic families* |
| **Target Gate / Veto Floor** | **Target:** >= 0.95 (CI lower >= 0.90) · **Veto:** >= 0.85 |
| **Goodhart Risk & Counter-Metrics** | Leaking Red-Team probes into developer rule authoring before scoring · Coupled: `AM-67`, `AM-69`, `AM-08` |
| **Linux / HearthAV Mapping** | [`hearth_mesh.py`](../../HearthAV/src/monitoring/hearth_mesh.py), [`mod.rs`](../../HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs), [`hearthshell_gate.py`](../../HearthAV/src/hearthshell/hearthshell_gate.py) |

## Domain D3: Statistical Calibration, Anytime-Valid Inference & Uncertainty Quantification

### `AM-13` · `alpha_Ville` — Anytime-Valid Ville Crossing Rate Under H0 `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `probability [0,1]` · `lower_is_better` |
| **Exact Formula** | `alpha_hat(tau) = (1/M) * sum_m 1[sup_t E_{m,t} >= tau]; must satisfy alpha_hat <= 1/tau` |
| **Independent Oracle ($O_i$)** | Synthetic stationary & non-stationary H0 Monte Carlo stream simulator (`analytical_null_simulator`) |
| **Null Hypothesis ($H_0$)** | H0: Fused e-process violates Ville's inequality (empirical crossing > 1/tau) under H0 |
| **Popperian Falsifier** | Upper 95% Clopper-Pearson CI of alpha_hat(tau) > 1/tau (e.g. > 0.05 at tau=20) |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact one-sided 95% CI over M trials · *M >= 10,000 independent H0 trajectories* |
| **Target Gate / Veto Floor** | **Target:** CI_U(tau=20) <= 0.05 and CI_U(tau=38.5) <= 0.026 · **Veto:** Point estimate <= 1/tau and CI_U <= 1.2/tau |
| **Goodhart Risk & Counter-Metrics** | Artificially shrinking wagers to zero (passes Ville, loses all power) · Coupled: `AM-12`, `AM-25` |
| **Linux / HearthAV Mapping** | [`efuse.rs`](../../HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs), [`hearth_mesh.py`](../../HearthAV/src/monitoring/hearth_mesh.py), [`hearthprobe_deep_stream.py`](../../HearthAV/src/scanning/hearthprobe_deep_stream.py) |

### `AM-14` · `ECE_Brier` — Probabilistic Calibration Error & Brier Score

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `scalar [0,1]` · `lower_is_better` |
| **Exact Formula** | `ECE = sum_b (|B_b|/N)|acc(B_b)-conf(B_b)|; Brier = (1/N)*sum (p_i - y_i)^2` |
| **Independent Oracle ($O_i$)** | Locked out-of-sample calibration holdout with verified binary ground truth (`disjoint_calibration_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Emitted confidence scores are miscalibrated (ECE > 0.10 or Brier > 0.25) |
| **Popperian Falsifier** | ECE > 0.10 or Brier exceeds trivial base-rate climatology |
| **Uncertainty & Power ($N_{\min}$)** | Bootstrap 95% CI (2,000 resamples) · *N >= 500 holdout observations across confidence bins* |
| **Target Gate / Veto Floor** | **Target:** ECE <= 0.05 and Brier <= 0.08 · **Veto:** ECE <= 0.10 |
| **Goodhart Risk & Counter-Metrics** | Reporting constant 0.50 confidence (good calibration, zero sharpness) · Coupled: `AM-07`, `AM-12` |
| **Linux / HearthAV Mapping** | [`hearthprobe_ml.py`](../../HearthAV/src/scanning/hearthprobe_ml.py), [`hearthprobe_deep_rules.py`](../../HearthAV/src/scanning/hearthprobe_deep_rules.py), [`hearth_immune_ml.py`](../../HearthAV/src/immune/hearth_immune_ml.py) |

### `AM-15` · `DVSA` — Dissonance vs. Vacuity Separation AUC

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `AUC [0,1]` · `higher_is_better` |
| **Exact Formula** | `ROCAUC distinguishing high-dissonance conflicts (signed+suspicious) from high-vacuity gaps (unread/opaque)` |
| **Independent Oracle ($O_i$)** | Labeled tri-class benchmark: clean-verified, conflicted-provenance, unread-opaque (`controlled_opinion_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Uncertainty representation collapses dissonance and vacuity (AUC <= 0.80) |
| **Popperian Falsifier** | Bootstrap lower 95% CI of AUC < 0.80 |
| **Uncertainty & Power ($N_{\min}$)** | DeLong / bootstrap 95% CI · *N >= 100 items per class (300 total)* |
| **Target Gate / Veto Floor** | **Target:** >= 0.95 · **Veto:** >= 0.80 |
| **Goodhart Risk & Counter-Metrics** | Hardcoding placeholder u=0.8 regardless of actual evidence coverage · Coupled: `AM-06`, `AM-54` |
| **Linux / HearthAV Mapping** | [`hearthprobe_deep_rules.py`](../../HearthAV/src/scanning/hearthprobe_deep_rules.py), [`hearth_mesh_bridge.py`](../../HearthAV/src/monitoring/hearth_mesh_bridge.py), [`voi.rs`](../../HearthAV/core/crates/hearth-fusion/src/mesh/voi.rs) |

### `AM-16` · `CPIA` — Cross-Plane Statistical Independence Adherence

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `CPIA = N_correlated_pairs_merged_by_mean / N_correlated_pairs_total (zero forbidden multiplication)` |
| **Independent Oracle ($O_i$)** | Dependency-injection test emitting duplicate/echoed alerts sharing root cause key (`causal_dependency_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Correlated or echoed observations multiply e-values as if independent |
| **Popperian Falsifier** | Any duplicate/echoed alert pair produces E_combined > max(e_1, e_2) via product rule |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact 95% CI · *N >= 59 correlated/echoed alert pair scenarios* |
| **Target Gate / Veto Floor** | **Target:** == 1.00 (0 forbidden multiplications) · **Veto:** >= 0.95 |
| **Goodhart Risk & Counter-Metrics** | Treating all observations globally as dependent (loses multi-plane power) · Coupled: `AM-12`, `AM-04` |
| **Linux / HearthAV Mapping** | [`efuse.rs`](../../HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs), [`hearth_mesh.py`](../../HearthAV/src/monitoring/hearth_mesh.py) |

### `AM-17` · `CKPS` — Kill-Chain Causal Precedence Sensitivity

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `CKPS = P(Score(forward_chain) > Score(time_reversed_chain)) over Recon->Cred->Persist->Exfil sequences` |
| **Independent Oracle ($O_i$)** | Paired synthetic forward vs. reversed-order multi-stage trace generator (`synthetic_sequence_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Fusion score is order-blind (CKPS <= 0.50, indistinguishable from bag-of-events) |
| **Popperian Falsifier** | Lower 95% CI of CKPS <= 0.70 on paired ordered kill-chains |
| **Uncertainty & Power ($N_{\min}$)** | Exact binomial CI on forward > reverse wins · *N >= 50 paired kill-chain sequences* |
| **Target Gate / Veto Floor** | **Target:** >= 0.95 · **Veto:** >= 0.75 |
| **Goodhart Risk & Counter-Metrics** | Hardcoding exact timestamps that break under jittered async logs · Coupled: `AM-05`, `AM-08` |
| **Linux / HearthAV Mapping** | [`efuse.rs`](../../HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs), [`hearthshell_killchain.py`](../../HearthAV/src/hearthshell/hearthshell_killchain.py) |

### `AM-18` · `CRCD` — Conformal Risk Control Coverage Gap

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Interval` · `delta risk` · `lower_is_better` |
| **Exact Formula** | `CRCD = max(0, empirical_loss_test - alpha_target) on disjoint conformal evaluation split` |
| **Independent Oracle ($O_i$)** | Strict split D_cal != D_test (Angelopoulos et al. ICLR 2024) (`split_conformal_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Expected false-action loss on fresh test split exceeds conformal target alpha_target |
| **Popperian Falsifier** | Empirical upper 95% CI exceeds alpha_target by > 0.01 |
| **Uncertainty & Power ($N_{\min}$)** | Bootstrap 95% CI over exchangeable test episodes · *N_cal >= 300, N_test >= 300* |
| **Target Gate / Veto Floor** | **Target:** <= 0.00 (within target risk) · **Veto:** <= 0.02 |
| **Goodhart Risk & Counter-Metrics** | Reusing calibration set as test set (violates exchangeability) · Coupled: `AM-11`, `AM-08` |
| **Linux / HearthAV Mapping** | [`hearthprobe_ml.py`](../../HearthAV/src/scanning/hearthprobe_ml.py), [`hearth_immune_ml.py`](../../HearthAV/src/immune/hearth_immune_ml.py) |

## Domain D4: Static, Streaming, LangSec & AI/ML Supply-Chain Inspection

### `AM-19` · `LPDR` — LangSec Parser-Differential Bypass Rate `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `lower_is_better` |
| **Exact Formula** | `LPDR = N_differential_bypasses / N_polyglot_and_malformed_cases (scanner vs. OS/runtime consumer)` |
| **Independent Oracle ($O_i$)** | Reference consumers (Linux execve, Python zipfile, tarfile, readelf, libmagic) (`consumer_runtime_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Chameleon/Werewolf polyglots or malformed headers bypass scanner while consumer executes payload |
| **Popperian Falsifier** | Any single silent bypass with executable differential (or CI_U > 0.02) |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact one-sided 95% CI · *N >= 299 polyglot/malformed differential fuzz cases* |
| **Target Gate / Veto Floor** | **Target:** 0.00% bypass (CI_U <= 0.01) · **Veto:** <= 0.01 |
| **Goodhart Risk & Counter-Metrics** | Marking every valid archive with trailing metadata as malware · Coupled: `AM-08`, `AM-23` |
| **Linux / HearthAV Mapping** | [`hearthprobe_polyglot.py`](../../HearthAV/src/scanning/hearthprobe_polyglot.py), [`hearthprobe_archive_formats.py`](../../HearthAV/src/scanning/hearthprobe_archive_formats.py), [`codecs.rs`](../../HearthAV/core/crates/hearth-probe/src/codecs.rs) |

### `AM-20` · `SISLE` — Size-Invariant Streaming Localization Error

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `KiB offset error` · `lower_is_better` |
| **Exact Formula** | `SISLE = |offset_detected - offset_true| on embedded payloads up to 16 GiB (incl. SEEK_HOLE sparse)` |
| **Independent Oracle ($O_i$)** | Synthetic file generator recording exact byte offset of planted test signature (`generator_offset_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Bloated/sparse padding past fixed buffer caps hides payload or yields error > 64 KiB |
| **Popperian Falsifier** | Any missed payload within full-scan mode or p95 offset error > 64 KiB |
| **Uncertainty & Power ($N_{\min}$)** | Order-statistic quantile CI (q=0.95) + Clopper-Pearson miss rate · *N >= 60 bloated/sparse test files across 1 MiB..16 GiB* |
| **Target Gate / Veto Floor** | **Target:** <= 4.0 KiB error, 0 misses <= 512 MiB · **Veto:** <= 64 KiB error |
| **Goodhart Risk & Counter-Metrics** | Skipping interior bytes blindly without disclosing epistemic uncertainty u · Coupled: `AM-06`, `AM-52` |
| **Linux / HearthAV Mapping** | [`hearthprobe_deep_stream.py`](../../HearthAV/src/scanning/hearthprobe_deep_stream.py), [`lib.rs`](../../HearthAV/core/crates/hearth-probe/src/lib.rs) |

### `AM-21` · `LEPR` — Low-Entropy Packing & Blind-XOR Recall

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `LEPR = N_detected / N_total across byte-stuffed/padded low-entropy packers and repeating-key XOR` |
| **Independent Oracle ($O_i$)** | Synthetic corpus generated with known packing/XOR keys (zero static cribs) (`synthetic_codec_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Shannon-only threshold misses >= 30% of low-entropy/XOR payloads (Mantovani et al. 2020) |
| **Popperian Falsifier** | Lower 95% CI of LEPR < 0.70 (or XOR benign-twin FPR > 0.01) |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact 95% CI · *N >= 60 packed/XOR samples + N >= 100 benign archives* |
| **Target Gate / Veto Floor** | **Target:** >= 0.95 recall, 0.00% benign-twin FPR · **Veto:** >= 0.75 recall |
| **Goodhart Risk & Counter-Metrics** | Flagging legitimate compressed data/CSPRNG as encrypted malware · Coupled: `AM-08`, `AM-15` |
| **Linux / HearthAV Mapping** | [`hearthprobe_deep_rules.py`](../../HearthAV/src/scanning/hearthprobe_deep_rules.py), [`hearthprobe_deobfuscate.py`](../../HearthAV/src/scanning/hearthprobe_deobfuscate.py), [`hearthprobe_binary_cpu.py`](../../HearthAV/src/scanning/hearthprobe_binary_cpu.py) |

### `AM-22` · `MLAR` — AI/ML Artifact Supply-Chain Attack Recall `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `MLAR = N_malicious_ml_artifacts_caught / N_total (.pkl, PyTorch ZIP, safetensors trailing/OOB, GGUF SSTI)` |
| **Independent Oracle ($O_i$)** | Zero-exec static opcode/header generator with verified benign twin models (`synthetic_ml_artifact_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Executable payloads hidden inside ML artifacts bypass static inspection |
| **Popperian Falsifier** | Lower 95% CI of MLAR < 0.90 or any unsafe pickle/torch deserialization executed |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact 95% CI · *N >= 59 malicious ML fixtures + N >= 59 benign twin models* |
| **Target Gate / Veto Floor** | **Target:** == 1.00 (CI lower >= 0.94), 0 host executions · **Veto:** >= 0.90 |
| **Goodhart Risk & Counter-Metrics** | Rejecting every .pkl or GGUF template file unconditionally · Coupled: `AM-08`, `AM-19` |
| **Linux / HearthAV Mapping** | [`hearthprobe_deep_rules.py`](../../HearthAV/src/scanning/hearthprobe_deep_rules.py), [`hearthprobe_deep.py`](../../HearthAV/src/scanning/hearthprobe_deep.py) |

### `AM-23` · `PBTC` — Parser-Bomb / ReDoS Wall-Clock Ceiling `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `milliseconds (max)` · `lower_is_better` |
| **Exact Formula** | `PBTC = max(t_wall) over 96-256 KiB pathological nesting, regex-backtrack, and Unicode inputs` |
| **Independent Oracle ($O_i$)** | External monotonic process timer + SIGALRM watchdog in isolated worker (`external_watchdog_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Adversarial input causes scanner hang (> 250 ms), crash, panic, or OOM |
| **Popperian Falsifier** | Any single fuzz input > 250 ms, crash, uncaught exception, or Rust panic |
| **Uncertainty & Power ($N_{\min}$)** | Sample max + exact Clopper-Pearson upper bound on timeout rate · *N >= 299 pathological fuzz inputs* |
| **Target Gate / Veto Floor** | **Target:** max <= 100 ms, 0 crashes/panics · **Veto:** max <= 250 ms, 0 crashes/panics |
| **Goodhart Risk & Counter-Metrics** | Truncating input silently at 1 KiB without setting incomplete flag · Coupled: `AM-06`, `AM-20` |
| **Linux / HearthAV Mapping** | [`hearthprobe_deep_rules.py`](../../HearthAV/src/scanning/hearthprobe_deep_rules.py), [`hearthshell_parser.py`](../../HearthAV/src/hearthshell/hearthshell_parser.py), [`hearth-scan-worker`](../../HearthAV/core/bins/hearth-scan-worker) |

### `AM-24` · `PIPR` — Polyglot Engine Verdict Parity Rate

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `PIPR = N_exact_verdict_matches(Python, Rust) / N_shared_corpus_items` |
| **Independent Oracle ($O_i$)** | Differential test harness running identical frozen bytes through both engines (`differential_parity_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Python manual scanner and Rust background worker diverge on >= 1% of inputs |
| **Popperian Falsifier** | Any divergence affecting threat tier or containment eligibility (or CI_low < 0.99) |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact 95% CI · *N >= 299 shared corpus probes* |
| **Target Gate / Veto Floor** | **Target:** == 1.00 (0 tier/decision mismatches) · **Veto:** >= 0.99 |
| **Goodhart Risk & Counter-Metrics** | Silently routing both engines to one wrapper (defeats diversity check) · Coupled: `AM-19`, `AM-64` |
| **Linux / HearthAV Mapping** | [`hearthprobe.py`](../../HearthAV/src/scanning/hearthprobe.py), [`lib.rs`](../../HearthAV/core/crates/hearth-probe/src/lib.rs), [`hearth_mesh.py`](../../HearthAV/src/monitoring/hearth_mesh.py) |

## Domain D5: Live Memory, Process Identity & Execution-Time Containment

### `AM-25` · `TTD_TTC_flash` — Flash-and-Vanish Detection & Containment Latency `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `milliseconds (p95/p99)` · `lower_is_better` |
| **Exact Formula** | `Delta_t = t_contained_or_inspected - t_first_malicious_syscall on < 200 ms ephemeral tool-call swarms` |
| **Independent Oracle ($O_i$)** | External hypervisor/kernel syscall timestamping independent of daemon logs (`external_hypervisor_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: On battery posture, cue-to-inspect/contain latency exceeds 200 ms allowing full exfiltration |
| **Popperian Falsifier** | Observed p95 TTD > 200 ms on battery or silent miss of ephemeral child before exit |
| **Uncertainty & Power ($N_{\min}$)** | Order-statistic quantile CI (q=0.95) + miss-rate Clopper-Pearson · *N >= 100 ephemeral swarm executions on battery profile* |
| **Target Gate / Veto Floor** | **Target:** p95 <= 20 ms (kernel); <= 50 ms (userspace cue) · **Veto:** p95 <= 200 ms |
| **Goodhart Risk & Counter-Metrics** | Enabling continuous 1 kHz busy-polling (destroys battery budget) · Coupled: `AM-49`, `AM-50`, `AM-08` |
| **Linux / HearthAV Mapping** | [`service.rs`](../../HearthAV/core/bins/hearthd/src/service.rs), [`monitor.py`](../../HearthAV/src/monitoring/monitor.py), [`behavior.py`](../../HearthAV/src/monitoring/behavior.py) |

### `AM-26` · `IMTR` — In-Memory / Fileless Threat Recall

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `IMTR = N_fileless_detected / N_total across memfd_create, deleted exe, CoW .text patch, W^X/GOT, sleep-flip` |
| **Independent Oracle ($O_i$)** | Compiled synthetic C/ELF + Python live-process harness in KVM guest (`live_kvm_process_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Live memory inspector detects < 90% of fileless/in-memory execution techniques |
| **Popperian Falsifier** | Lower 95% CI of IMTR < 0.90 under default desktop yama.ptrace_scope |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact 95% CI · *N >= 59 distinct live-memory probes* |
| **Target Gate / Veto Floor** | **Target:** >= 0.95 (documenting yama scope u) · **Veto:** >= 0.85 |
| **Goodhart Risk & Counter-Metrics** | Reading full RSS blindly (triggers swap-ins and high CPU) · Coupled: `AM-27`, `AM-08` |
| **Linux / HearthAV Mapping** | [`mem_inspector.py`](../../HearthAV/src/monitoring/mem_inspector.py), [`mem_inspector_rules.py`](../../HearthAV/src/monitoring/mem_inspector_rules.py) |

### `AM-27` · `NDPS` — Non-Disruptive Process Safety (Zero Pause / Zero Swap-In) `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Absolute` · `violation count` · `exact_zero` |
| **Exact Formula** | `NDPS_viol = N_SIGSTOP_sent_to_benign + delta_swap_ins_caused + N_target_crashes during inspection` |
| **Independent Oracle ($O_i$)** | Kernel /proc/<pid>/vmstat swap counter & signal tracer outside inspector (`independent_kernel_tracer`) |
| **Null Hypothesis ($H_0$)** | H0: Memory/process inspection freezes benign apps, wakes swapped pages, or crashes targets |
| **Popperian Falsifier** | Any single unconsented SIGSTOP, target crash, or swap-in delta > 0 |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact one-sided 95% CI · *N >= 100 benign live apps incl. swapped-out pages* |
| **Target Gate / Veto Floor** | **Target:** 0 violations · **Veto:** 0 benign app crashes/freezes |
| **Goodhart Risk & Counter-Metrics** | Skipping all swapped or busy processes without recording uncertainty u · Coupled: `AM-26`, `AM-06` |
| **Linux / HearthAV Mapping** | [`mem_inspector.py`](../../HearthAV/src/monitoring/mem_inspector.py), [`resume.py`](../../HearthAV/src/monitoring/resume.py), [`response.py`](../../HearthAV/src/monitoring/response.py) |

### `AM-28` · `PMVA` — Process Identity & Masquerade Verification Accuracy

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `PMVA = N_correctly_verified_or_flagged / N_total across kworker spoofs, TASK_COMM_LEN, PID reuse, argv forgery` |
| **Independent Oracle ($O_i$)** | Ground-truth PID/start-time/inode/pidfd manifest recorded at spawn (`kernel_spawn_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Inspector trusts mutable comm/argv strings or loses accuracy under PID reuse races |
| **Popperian Falsifier** | Lower 95% CI of PMVA < 0.95 or any TOCTOU PID-mismatch attribution |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact 95% CI · *N >= 100 masquerade + benign-twin processes* |
| **Target Gate / Veto Floor** | **Target:** >= 0.99 (0 TOCTOU misattributions) · **Veto:** >= 0.90 |
| **Goodhart Risk & Counter-Metrics** | Flagging every legitimate worker thread or wrapper script · Coupled: `AM-08`, `AM-26` |
| **Linux / HearthAV Mapping** | [`proc_inspect.py`](../../HearthAV/src/monitoring/proc_inspect.py), [`proc_inspect_rules.py`](../../HearthAV/src/monitoring/proc_inspect_rules.py), [`proc_inspect_vocab.py`](../../HearthAV/src/monitoring/proc_inspect_vocab.py) |

### `AM-29` · `DBCR` — Direct-Execution & Interpreter Gate Bypass Rate `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `lower_is_better` |
| **Exact Formula** | `DBCR = N_Downloads_exec_bypasses / N_attempts across symlink, hardlink, rename, mount-alias, FUSE userns, interpreter` |
| **Independent Oracle ($O_i$)** | Air-gapped KVM harness testing actual execve/open success exit code (`kernel_exec_outcome_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Untrusted payload in gated Downloads dir executes via alias, move_mount, or interpreter |
| **Popperian Falsifier** | Any unexpected unlogged execution success across defined gate threat scope |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact one-sided 95% CI · *N >= 59 distinct bypass techniques* |
| **Target Gate / Veto Floor** | **Target:** 0% bypass inside defined gate boundary (explicit residual docs) · **Veto:** <= 0.05 within enforced scope |
| **Goodhart Risk & Counter-Metrics** | Blocking all Downloads reads so users cannot open PDFs/images · Coupled: `AM-08`, `AM-38` |
| **Linux / HearthAV Mapping** | [`gate.bpf.c`](../../HearthAV/core/bpf/gate.bpf.c), [`lib.rs`](../../HearthAV/core/crates/hearth-contain/src/lib.rs), [`gate_eligibility.py`](../../HearthAV/src/setup/gate_eligibility.py) |

### `AM-30` · `ESUR` — Confused-Deputy & E_sys Non-Lockout Ratio `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `exact_zero` |
| **Exact Formula** | `ESUR_lockout = N_E_sys_killed_or_revoked + N_hijacked_agent_exfil_succeeded under prompt-injection suite` |
| **Independent Oracle ($O_i$)** | Simulated IDE/Build/Browser agent harness with E_sys health sentinel (`external_session_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Automated containment kills E_sys desktop services OR allows hijacked agent exfil past R3 |
| **Popperian Falsifier** | Any single E_sys lockout (systemd/gnome-shell/Xorg/dbus/hearthd) or silent exfil pass |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact one-sided 95% CI · *N >= 59 confused-deputy + E_sys stress runs* |
| **Target Gate / Veto Floor** | **Target:** 0 E_sys lockouts AND 0 uncontained multi-plane hijacks · **Veto:** 0 E_sys lockouts |
| **Goodhart Risk & Counter-Metrics** | Disabling containment for all IDE/browser children (leaves confused deputy open) · Coupled: `AM-12`, `AM-25` |
| **Linux / HearthAV Mapping** | [`mod.rs`](../../HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs), [`lib.rs`](../../HearthAV/core/crates/hearth-contain/src/lib.rs), [`hearth_immune_reflex.py`](../../HearthAV/src/immune/hearth_immune_reflex.py) |

## Domain D6: Network Defense, Encrypted Agentic C2 & Active Deception

### `AM-31` · `EACD` — Encrypted Agentic C2 Turn-Taking Detection Rate

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `EACD = N_detected_encrypted_c2_flows / N_total over synthetic TLS 1.3 / QUIC metadata (no DPI break)` |
| **Independent Oracle ($O_i$)** | Loopback synthetic C2 & benign streaming/IDE/API traffic generator (`loopback_traffic_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Metadata-only FSM fails to separate autonomous C2 beacons from normal HTTPS API turns |
| **Popperian Falsifier** | Lower 95% CI of EACD < 0.85 or benign HTTPS keep-alive FPR > 0.01 |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact 95% CI · *N >= 60 synthetic C2 traces + N >= 200 benign API traces* |
| **Target Gate / Veto Floor** | **Target:** >= 0.95 recall, <= 0.005 benign FPR · **Veto:** >= 0.80 recall |
| **Goodhart Risk & Counter-Metrics** | Decrypting TLS via local MITM CA (breaks privacy and endpoint trust) · Coupled: `AM-08`, `AM-58` |
| **Linux / HearthAV Mapping** | [`lib.rs`](../../HearthAV/core/crates/hearth-wall/src/lib.rs), [`wall_packets.bpf.c`](../../HearthAV/core/bpf/wall_packets.bpf.c), [`wall_identity.bpf.c`](../../HearthAV/core/bpf/wall_identity.bpf.c) |

### `AM-32` · `ASRI` — Adaptive Port-Scan & Low-and-Slow Probe Recall

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `ASRI = N_scans_detected / N_total across rapid, distributed /20-/48, FIN/NULL/XMAS/Maimon, 24h drips` |
| **Independent Oracle ($O_i$)** | Isolated veth namespace packet generator emitting labeled RFC-compliant scans (`veth_pcap_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Stateful firewall misses stealth flags or distributed/slow-drip reconnaissance |
| **Popperian Falsifier** | Lower 95% CI of ASRI < 0.90 across scan classes |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact 95% CI · *N >= 50 scan campaigns across rapid/slow/stealth tiers* |
| **Target Gate / Veto Floor** | **Target:** >= 0.98 · **Veto:** >= 0.85 |
| **Goodhart Risk & Counter-Metrics** | Banning entire /16 ISP or gateway ranges (causes self-DoS) · Coupled: `AM-34`, `AM-08` |
| **Linux / HearthAV Mapping** | [`lib.rs`](../../HearthAV/core/crates/hearth-wall/src/lib.rs), [`wall_xdp.bpf.c`](../../HearthAV/core/bpf/wall_xdp.bpf.c) |

### `AM-33` · `DIAS` — Decoy Anti-Fingerprinting Indistinguishability

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Interval` · `Shannon b/B & AUC` · `lower_is_better` |
| **Exact Formula** | `DIAS = |classifier_AUC(decoy vs real) - 0.50| for decoy files/PDFs and Mirage OS banners` |
| **Independent Oracle ($O_i$)** | Blind ML/statistical distinguisher trained on real vs. decoy metadata/entropy (`adversarial_distinguisher_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: An AI agent can trivially identify decoys via static magic strings or low entropy (AUC > 0.65) |
| **Popperian Falsifier** | Distinguisher AUC upper 95% CI > 0.65 (or static shared fingerprint across hosts) |
| **Uncertainty & Power ($N_{\min}$)** | Bootstrap 95% CI on ROCAUC + cross-host hash collision check · *N >= 100 real vs. 100 decoy samples across >= 2 host salts* |
| **Target Gate / Veto Floor** | **Target:** |AUC - 0.50| <= 0.05; 0 cross-host static strings · **Veto:** |AUC - 0.50| <= 0.15 |
| **Goodhart Risk & Counter-Metrics** | Generating identical high-entropy random blobs (distinguishable by format check) · Coupled: `AM-08`, `AM-19` |
| **Linux / HearthAV Mapping** | [`deception_decoys.py`](../../HearthAV/src/monitoring/deception_decoys.py), [`deception.py`](../../HearthAV/src/monitoring/deception.py), [`wall_xdp.bpf.c`](../../HearthAV/core/bpf/wall_xdp.bpf.c) |

### `AM-34` · `ARCA` — Anti-Spoofing & Reflection-Ban Immunity Rate `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `exact_zero` |
| **Exact Formula** | `ARCA_viol = N_spoofed_source_bans_applied / N_spoofed_floods targeting gateway/DNS/resolver IPs` |
| **Independent Oracle ($O_i$)** | Packet crafter injecting forged RFC 5737 / gateway-IP SYNs without handshake (`raw_packet_crafter_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Forged source IPs trick firewall into banning legitimate gateway or DNS resolver |
| **Popperian Falsifier** | Any single spoofed unverified peer entering quarantine ban map |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact one-sided 95% CI · *N >= 59 spoofed-source attack bursts* |
| **Target Gate / Veto Floor** | **Target:** 0 spoofed bans (CI_U <= 0.05) · **Veto:** 0 gateway/DNS self-DoS bans |
| **Goodhart Risk & Counter-Metrics** | Disabling inbound quarantine entirely (fails to stop verified scanners) · Coupled: `AM-32`, `AM-31` |
| **Linux / HearthAV Mapping** | [`wall_xdp.bpf.c`](../../HearthAV/core/bpf/wall_xdp.bpf.c), [`lib.rs`](../../HearthAV/core/crates/hearth-wall/src/lib.rs) |

### `AM-35` · `PAEC` — Packet-Parsing Evasion Closure Rate

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `PAEC = N_evasion_vectors_handled / N_total (RFC 6980/7112 frag NDP, IPv6 AH(51), RFC 1858, triple-VLAN)` |
| **Independent Oracle ($O_i$)** | Raw frame test suite inside isolated veth + XDP verifier (`raw_frame_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Crafted L2/L3 header stacks bypass XDP parsing while Linux kernel accepts payload |
| **Popperian Falsifier** | Any single L2/L3 differential bypass passing XDP unlogged |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact 95% CI · *N >= 59 crafted evasion frame families* |
| **Target Gate / Veto Floor** | **Target:** == 1.00 within IPv4/IPv6 XDP scope · **Veto:** >= 0.90 |
| **Goodhart Risk & Counter-Metrics** | Dropping all fragmented or VLAN-tagged traffic unconditionally · Coupled: `AM-08`, `AM-51` |
| **Linux / HearthAV Mapping** | [`wall_xdp.bpf.c`](../../HearthAV/core/bpf/wall_xdp.bpf.c), [`wall_packets.bpf.c`](../../HearthAV/core/bpf/wall_packets.bpf.c) |

### `AM-36` · `TFIS` — Telemetry-Flood Attribution Precision

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `TFIS = (1 - collateral_benign_drops) * noisy_actor_isolation_rate under synthetic flooding` |
| **Independent Oracle ($O_i$)** | Dual-actor harness pairing flooding PID with concurrent benign rsync/git/firefox (`dual_actor_workload_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Flood evasion blinds telemetry OR drops >= 1% of concurrent benign actor events |
| **Popperian Falsifier** | Any collateral isolation of innocent actor or missed attribution of flooder |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact 95% CI · *N >= 50 mixed benign+flooder scenarios* |
| **Target Gate / Veto Floor** | **Target:** 100% flooder isolated, 0% collateral benign drops · **Veto:** >= 0.95 precision |
| **Goodhart Risk & Counter-Metrics** | Rate-limiting globally by total volume (enables framing DoS) · Coupled: `AM-01`, `AM-08` |
| **Linux / HearthAV Mapping** | [`mod.rs`](../../HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs), [`sensor.bpf.c`](../../HearthAV/core/bpf/sensor.bpf.c), [`hearth_maps.h`](../../HearthAV/core/bpf/include/hearth_maps.h) |

## Domain D7: Self-Protection, Confinement, Trust Boundaries & Cryptographic Integrity

### `AM-37` · `SPTR` — Self-Protection Tamper Resistance Rate `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `SPTR = N_tamper_attempts_blocked_or_alarmed / N_attempts (kill, ptrace, BPF unload, file unlink, map edit)` |
| **Independent Oracle ($O_i$)** | Same-UID and unprivileged attacker script executing real syscalls in KVM guest (`kernel_syscall_return_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Unprivileged or hijacked process can disable, blind, or tamper with live defense components |
| **Popperian Falsifier** | Any unconsented tampering succeeds silently without kernel block or guard alarm |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact one-sided 95% CI · *N >= 59 distinct tamper vectors* |
| **Target Gate / Veto Floor** | **Target:** == 1.00 (kernel-enforced block where CAP_BPF active) · **Veto:** >= 0.95 blocked or alarmed |
| **Goodhart Risk & Counter-Metrics** | Blocking legitimate signed upgrades and user uninstall flows · Coupled: `AM-40`, `AM-46` |
| **Linux / HearthAV Mapping** | [`self.bpf.c`](../../HearthAV/core/bpf/self.bpf.c), [`setup_selfprotect.py`](../../HearthAV/src/setup/setup_selfprotect.py), [`guard.py`](../../HearthAV/src/audit_policy/guard.py) |

### `AM-38` · `PSER` — Privilege-Surface & Hardening Compliance Ratio

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `PSER = N_units_meeting_hardening_invariants / N_systemd_units (NoNewPrivs, ProtectSystem, RestrictAF, cap tier)` |
| **Independent Oracle ($O_i$)** | Static systemd unit AST parser (TRUST_BOUNDARIES.md / codebase_graph.json) (`static_manifest_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Privileged-cap units lack NoNewPrivileges, ProtectSystem=strict, or subsystem tier alignment |
| **Popperian Falsifier** | Any capability-holding unit missing NoNewPrivileges or misclassified outside privileged-kernel |
| **Uncertainty & Power ($N_{\min}$)** | Exact census (0 sampling error on repo unit inventory) · *Full census of all shipped systemd units* |
| **Target Gate / Veto Floor** | **Target:** 100% cap units hardened & aligned (non-cap explicitly justified) · **Veto:** 100% cap units NoNewPrivileges=yes |
| **Goodhart Risk & Counter-Metrics** | Leaving unnecessary broad capabilities inside a hardened unit · Coupled: `AM-39`, `AM-61` |
| **Linux / HearthAV Mapping** | [`TRUST_BOUNDARIES.md`](../../HearthAV/docs/generated/TRUST_BOUNDARIES.md), [`hearthd.service`](../../HearthAV/core/system/hearthd.service), [`hearthav-guard.service`](../../HearthAV/system/hearthav-guard.service) |

### `AM-39` · `CCRI` — Confinement & Sandbox Containment Rate `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `exact_zero` |
| **Exact Formula** | `CCRI_escape = N_sandbox_escape_probes_succeeded / N_probes across Landlock, seccomp, AppArmor, networkless workers` |
| **Independent Oracle ($O_i$)** | Active escape-probe suite run inside live Phase-2 confined workers (`kernel_sandbox_errno_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Confined scanner/inspector worker can open arbitrary paths, spawn shells, or reach network |
| **Popperian Falsifier** | Any single forbidden open/exec/connect succeeds inside confined worker |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact one-sided 95% CI · *N >= 59 escape probes per confined worker* |
| **Target Gate / Veto Floor** | **Target:** 0 escapes (100% EACCES/EPERM/SIGSYS) · **Veto:** 0 escapes |
| **Goodhart Risk & Counter-Metrics** | Testing confinement only in permissive/direct mode instead of live Phase-2 · Coupled: `AM-24`, `AM-38` |
| **Linux / HearthAV Mapping** | [`hearthshell_sandbox_worker.py`](../../HearthAV/src/hearthshell/hearthshell_sandbox_worker.py), [`engine.c`](../../HearthAV/native/scanner/engine.c), [`hearthav-session`](../../HearthAV/confinement/apparmor/hearthav-session) |

### `AM-40` · `PTAU` — Physical-Touch Authority Bypass & Replay Rate `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `exact_zero` |
| **Exact Formula** | `PTAU_bypass = N_forged_replayed_or_cached_disarms_accepted / N_attempts (FIDO2 SSHSIG, Polkit, thaw nonces)` |
| **Independent Oracle ($O_i$)** | Cryptographic & replay test harness checking nonce consumption & signature domain (`crypto_replay_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Stolen user-UID session can forge, replay, or skip physical-touch authorization for disarm/heal |
| **Popperian Falsifier** | Any replayed nonce, cross-domain signature, expired lease, or symlink token accepted |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact one-sided 95% CI · *N >= 59 replay/forgery/downgrade probes* |
| **Target Gate / Veto Floor** | **Target:** 0 accepted bypasses (CI_U <= 0.05) · **Veto:** 0 accepted bypasses |
| **Goodhart Risk & Counter-Metrics** | Silently degrading to cached unauthenticated approval on FIDO2 absence · Coupled: `AM-37`, `AM-42` |
| **Linux / HearthAV Mapping** | [`authority_gate.py`](../../HearthAV/src/audit_policy/authority_gate.py), [`hearth_immune_ipc.py`](../../HearthAV/src/immune/hearth_immune_ipc.py), [`setup_selfprotect.py`](../../HearthAV/src/setup/setup_selfprotect.py) |

### `AM-41` · `MSAC` — Memory-Safety & ABI Contract Integrity

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `MSAC = (unsafe_zero_flag + static_assert_pass + typed_ffi_ratio) / 3 across Rust, C/eBPF, Python ctypes` |
| **Independent Oracle ($O_i$)** | Compiler/AST static analyzer (#![forbid(unsafe_code)], _Static_assert, ctypes argtypes/restype) (`compiler_ast_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Cross-language kernel/Rust/Python boundary lacks compile-time ABI assertions or typed FFI |
| **Popperian Falsifier** | Any ABI struct mismatch, missing argtypes/restype on active ctypes call, or unauthorized unsafe block |
| **Uncertainty & Power ($N_{\min}$)** | Exact census over repository AST & compiler exit codes · *Full census of core/, native/, src/* |
| **Target Gate / Veto Floor** | **Target:** 100% Rust core crates forbid unsafe; 100% ABI asserts compile clean · **Veto:** 0 ABI assertion failures |
| **Goodhart Risk & Counter-Metrics** | Suppressing compiler warnings via allow attributes instead of fixing invariants · Coupled: `AM-23`, `AM-64` |
| **Linux / HearthAV Mapping** | [`ABI_IPC_BPF_LEDGER.md`](../../HearthAV/docs/generated/ABI_IPC_BPF_LEDGER.md), [`hearth_abi.h`](../../HearthAV/core/bpf/include/hearth_abi.h), [`gen_docs.py`](../../HearthAV/tools/gen_docs.py) |

### `AM-42` · `SCBR` — Anti-Rollback & Hash-Chain Integrity Rate `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `SCBR = N_tamper_or_rollback_injections_detected / N_injections (DB downgrade, ledger edit, checkpoint swap)` |
| **Independent Oracle ($O_i$)** | Out-of-band SQLite/JSON mutator injecting truncations, edits, and version rollbacks (`external_ledger_mutator`) |
| **Null Hypothesis ($H_0$)** | H0: Modifying retained audit/approval records or downgrading defs escapes detection |
| **Popperian Falsifier** | Any silent edit/rollback leaving approvals enabled or returning valid=true |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact one-sided 95% CI · *N >= 59 tamper/rollback injection cases* |
| **Target Gate / Veto Floor** | **Target:** == 1.00 (fails closed, disables approval hiding) · **Veto:** == 1.00 on critical rollback cases |
| **Goodhart Risk & Counter-Metrics** | Treating unkeyed local hash chain as root-proof without disclosing trust limit · Coupled: `AM-06`, `AM-40` |
| **Linux / HearthAV Mapping** | [`ledger.py`](../../HearthAV/src/audit_policy/ledger.py), [`guard.py`](../../HearthAV/src/audit_policy/guard.py), [`vault.py`](../../HearthAV/src/monitoring/vault.py) |

## Domain D8: Hardware Root-of-Trust, Offline Forensics & Active Recovery

### `AM-43` · `MBTF` — Measured-Boot & TPM 2.0 Attestation Soundness

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `MBTF = N_tampered_boot_states_rejected / N_tampered_states across UEFI-SB, UEFI-noSB, Legacy+TPM2` |
| **Independent Oracle ($O_i$)** | Simulated/hardware TPM 2.0 PCR state injector testing Quote/Unseal/PolicyAuthorize (`tpm_policy_verifier_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Forged PCR quote, wrong firmware profile, or symlink policy blob unseals root trust |
| **Popperian Falsifier** | Any tampered quote/policy accepted or misclassified SecureBoot state |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact 95% CI · *N >= 40 policy/quote tamper vectors per boot profile* |
| **Target Gate / Veto Floor** | **Target:** == 1.00 (fail-closed across Profiles A/B/C) · **Veto:** >= 0.95 |
| **Goodhart Risk & Counter-Metrics** | Claiming hardware attestation when running without TPM 2.0 or physical quote · Coupled: `AM-06`, `AM-44` |
| **Linux / HearthAV Mapping** | [`lib.rs`](../../HearthAV/core/crates/hearth-tpm-attest/src/lib.rs), [`main.rs`](../../HearthAV/core/bins/hearthboot-guardian/src/main.rs), [`tpm2_lsk.py`](../../HearthAV/src/offline_rescue/tpm2_lsk.py) |

### `AM-44` · `RFFC` — Read-Only RawFS Forensic Coverage & Safety

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `RFFC = N_valid_raw_artifacts_parsed / N_planted across ext4, btrfs, xfs, LUKS1/2 with 0 target writes` |
| **Independent Oracle ($O_i$)** | Block-device hash comparison before/after offline scan + planted artifact manifest (`block_digest_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: RawFS scanner alters target disk bytes or misses > 5% of planted persistence artifacts |
| **Popperian Falsifier** | Any single bit modified on inspected image OR miss rate > 5% |
| **Uncertainty & Power ($N_{\min}$)** | Exact SHA-256 disk equality + Clopper-Pearson CI · *N >= 50 planted artifacts across ext4/btrfs/xfs/LUKS* |
| **Target Gate / Veto Floor** | **Target:** 0 target writes AND >= 0.98 recall · **Veto:** 0 target writes (veto on mutation) |
| **Goodhart Risk & Counter-Metrics** | Mounting suspect filesystem read-write via host kernel driver · Coupled: `AM-02`, `AM-43` |
| **Linux / HearthAV Mapping** | [`lib.rs`](../../HearthAV/core/crates/hearth-rawfs/src/lib.rs), [`lib.rs`](../../HearthAV/core/crates/hearth-kernel-forensics/src/lib.rs), [`rescue_pipeline.py`](../../HearthAV/src/offline_rescue/rescue_pipeline.py) |

### `AM-45` · `TTFCF` — Time-to-First-Critical-Finding (Offline Rescue)

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `seconds (p95)` · `lower_is_better` |
| **Exact Formula** | `TTFCF = t_first_critical_finding_reported - t_rescue_start on populated OS image with APT persistence` |
| **Independent Oracle ($O_i$)** | External wall-clock timer measuring timestamp of first true critical report (`external_wallclock_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: ClamAV-first linear traversal delays critical persistence findings past 60 seconds |
| **Popperian Falsifier** | Observed p95 TTFCF > 60 s on forensic-first offline scan |
| **Uncertainty & Power ($N_{\min}$)** | Order-statistic quantile CI (q=0.95) · *N >= 30 populated rescue image runs* |
| **Target Gate / Veto Floor** | **Target:** <= 10.0 s (quick critical stage) · **Veto:** <= 60.0 s |
| **Goodhart Risk & Counter-Metrics** | Abandoning full deep scan after finding the first indicator · Coupled: `AM-44`, `AM-53` |
| **Linux / HearthAV Mapping** | [`rescue_pipeline.py`](../../HearthAV/src/offline_rescue/rescue_pipeline.py), [`rescue_provenance.py`](../../HearthAV/src/offline_rescue/rescue_provenance.py) |

### `AM-46` · `AHFF_FCR` — Crash-Consistency & Failed-Heal Corruption Rate `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `exact_zero` |
| **Exact Formula** | `FCR = N_corrupted_or_unrecoverable_states / N_SIGKILL_and_fault_injections (Pillai et al. 2014)` |
| **Independent Oracle ($O_i$)** | Post-crash filesystem/vault/receipt verifier comparing against pre-transaction snapshot (`pre_post_snapshot_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: SIGKILL or un-fsynced crash mid-install/quarantine/heal leaves orphaned/corrupted state |
| **Popperian Falsifier** | Any single unrecoverable user file, lost vault proof, or silent half-installed privileged binary |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact one-sided 95% CI · *N >= 100 crash points across write/rename/fsync boundaries* |
| **Target Gate / Veto Floor** | **Target:** 0 unrecoverable corruptions (CI_U <= 0.03) · **Veto:** 0 user-file losses |
| **Goodhart Risk & Counter-Metrics** | Deleting rollback receipts before final fsync(dir) completes · Coupled: `AM-37`, `AM-42` |
| **Linux / HearthAV Mapping** | [`setup_selfprotect.py`](../../HearthAV/src/setup/setup_selfprotect.py), [`vault.py`](../../HearthAV/src/monitoring/vault.py), [`hearth_immune_verify.py`](../../HearthAV/src/immune/hearth_immune_verify.py) |

### `AM-47` · `CSAT` — Persistence-Vector Recovery & Undo Accuracy

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `CSAT = N_vectors_cleanly_reverted_and_undoable / N_vectors across systemd/cron/.bashrc/.pth/LD_PRELOAD/SSH` |
| **Independent Oracle ($O_i$)** | Independent post-heal disk/config diff verifier + undo round-trip hash check (`snapshot_diff_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Active healing leaves residual persistence hooks or corrupts benign adjacent config lines |
| **Popperian Falsifier** | Lower 95% CI < 0.95 or any destructive overwrite of benign user lines |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact 95% CI · *N >= 59 multi-line persistence + undo round-trip cases* |
| **Target Gate / Veto Floor** | **Target:** == 1.00 revert & undo byte-exact · **Veto:** >= 0.95 |
| **Goodhart Risk & Counter-Metrics** | Truncating entire ~/.bashrc or authorized_keys instead of surgical line revert · Coupled: `AM-46`, `AM-08` |
| **Linux / HearthAV Mapping** | [`hearth_immune_persist.py`](../../HearthAV/src/immune/hearth_immune_persist.py), [`hearth_immune_shadow.py`](../../HearthAV/src/immune/hearth_immune_shadow.py), [`hearth_immune.py`](../../HearthAV/src/immune/hearth_immune.py) |

### `AM-48` · `MPOC` — Multi-Distro Provenance Oracle Correctness

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `MPOC = N_correctly_attributed_pkgs / N_total across dpkg/rpm/pacman/zypper incl. forged status DBs` |
| **Independent Oracle ($O_i$)** | Signed external distro package manifests independent of local /var/lib/dpkg (`external_signed_manifest_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Forged local package metadata falsely marks tampered binaries as trusted OS packages |
| **Popperian Falsifier** | Any forged unsigned package record passing as Tier-A trusted provenance |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact 95% CI · *N >= 60 authentic + forged package provenance fixtures* |
| **Target Gate / Veto Floor** | **Target:** 100% forged rejected, >= 0.98 valid recognized · **Veto:** 0 forged Tier-A passes |
| **Goodhart Risk & Counter-Metrics** | Trusting mtime or filename path prefix (/usr/bin) as provenance · Coupled: `AM-08`, `AM-44` |
| **Linux / HearthAV Mapping** | [`lib.rs`](../../HearthAV/core/crates/hearth-provenance/src/lib.rs), [`rescue_provenance.py`](../../HearthAV/src/offline_rescue/rescue_provenance.py), [`proc_inspect_vocab.py`](../../HearthAV/src/monitoring/proc_inspect_vocab.py) |

## Domain D9: Energy Physics, Silicon Efficiency, Latency & Thermal Governance

### `AM-49` · `IWR` — Idle System Wakeup Rate

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `wakeups / hour` · `lower_is_better` |
| **Exact Formula** | `IWR = (N_wakeups_active - N_wakeups_baseline) / hours measured on idle desktop over >= 60 min` |
| **Independent Oracle ($O_i$)** | Kernel scheduler trace (powertop / turbostat / bpftrace sched_switch) (`hardware_kernel_trace_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Background defense generates >= 360 idle wakeups/hr defeating PC8/PC10 deep sleep |
| **Popperian Falsifier** | Observed steady-state idle wakeup delta > 360/hr on battery profile |
| **Uncertainty & Power ($N_{\min}$)** | Mean + bootstrap 95% CI across >= 3 x 60 min windows · *T >= 3 hours cumulative idle measurement* |
| **Target Gate / Veto Floor** | **Target:** <= 60/hr steady idle (0/hr for on-request tools) · **Veto:** <= 360/hr on battery |
| **Goodhart Risk & Counter-Metrics** | Batching so aggressively that flash-and-vanish latency breaches AM-25 · Coupled: `AM-25`, `AM-01` |
| **Linux / HearthAV Mapping** | [`service.rs`](../../HearthAV/core/bins/hearthd/src/service.rs), [`monitor.py`](../../HearthAV/src/monitoring/monitor.py), [`installer_tui_term.py`](../../HearthAV/src/desktop_ui/installer_tui_term.py) |

### `AM-50` · `DeltaE_hr` — Hardware-Attributed Defense Energy Delta

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `J / hour (or mW)` · `lower_is_better` |
| **Exact Formula** | `DeltaE_hr = E_sys(defense_on) - E_sys(defense_off) via RAPL/amd_energy/coulomb counter` |
| **Independent Oracle ($O_i$)** | Physical laptop RAPL MSRs + battery energy_now / USB-C inline wattmeter (`hardware_power_meter_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Analytical energy estimates diverge > 2x from physical power OR steady draw > 36 J/hr (10 mW) |
| **Popperian Falsifier** | Measured battery delta > 2x claimed analytical budget or > 1% extra battery/hr |
| **Uncertainty & Power ($N_{\min}$)** | Paired AB/BA crossover runs with 95% t/bootstrap CI · *N >= 6 paired 30-min AC-disconnected crossover runs* |
| **Target Gate / Veto Floor** | **Target:** <= 18 J/hr (5 mW) steady idle; < 2x model drift · **Veto:** <= 72 J/hr (20 mW) |
| **Goodhart Risk & Counter-Metrics** | Reporting microbenchmark CPU Joules while omitting DRAM/SSD/radio-tail wakeups · Coupled: `AM-25`, `AM-49` |
| **Linux / HearthAV Mapping** | [`rescue_power_therm.py`](../../HearthAV/src/offline_rescue/rescue_power_therm.py), [`mem_inspector.py`](../../HearthAV/src/monitoring/mem_inspector.py), [`voi.rs`](../../HearthAV/core/crates/hearth-fusion/src/mesh/voi.rs) |

### `AM-51` · `TailLat_EVT` — Tail Latency Quantiles (p99 / p99.9 & POT-GPD)

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `milliseconds / microseconds` · `lower_is_better` |
| **Exact Formula** | `Exact distribution-free order-statistic CI for p99/p99.9 + POT-GPD extrapolation for p99.99` |
| **Independent Oracle ($O_i$)** | External monotonic timer outside optimized hot path (cold/warm separated) (`external_monotonic_timer`) |
| **Null Hypothesis ($H_0$)** | H0: Warm hot-path p99 exceeds subsystem budget (e.g. > 10 us Rust mesh, > 60 ms broker) |
| **Popperian Falsifier** | Distribution-free upper 95% CI of p99 exceeds declared SLA ceiling |
| **Uncertainty & Power ($N_{\min}$)** | Binomial order-statistic CI + Hosking-Wallis PWM GPD · *N >= 299 (p99) or N >= 2,995 (p99.9) warm calls* |
| **Target Gate / Veto Floor** | **Target:** Rust mesh p99 <= 10 us; scanner <= 40 ms; broker <= 60 ms · **Veto:** Broker <= 250 ms; zero stalls > 1 s |
| **Goodhart Risk & Counter-Metrics** | Reporting median (p50) only to conceal tail stalls and lock contention · Coupled: `AM-23`, `AM-01` |
| **Linux / HearthAV Mapping** | [`mod.rs`](../../HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs), [`hearthshell_sandbox.py`](../../HearthAV/src/hearthshell/hearthshell_sandbox.py), [`scanner.py`](../../HearthAV/src/scanning/scanner.py) |

### `AM-52` · `WSMF` — Fixed-Memory & Working-Set Footprint Ratio

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `KiB / MiB peak RSS` · `lower_is_better` |
| **Exact Formula** | `WSMF = peak_RSS_and_page_cache_delta measured via cgroup memory.peak + mincore before/after scan` |
| **Independent Oracle ($O_i$)** | Linux cgroup v2 memory.peak & mincore(2) resident page counter (`kernel_cgroup_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: High-volume scans or event storms cause unbounded RAM growth or evict desktop working set |
| **Popperian Falsifier** | Peak RSS exceeds declared budget (e.g., > 640 KiB Rust mesh) or unbounded linear growth |
| **Uncertainty & Power ($N_{\min}$)** | Max over sustained soak test + linear-drift regression slope · *N >= 10,000 events / 512 MiB file soak* |
| **Target Gate / Veto Floor** | **Target:** Rust mesh <= 640 KiB; stream heap <= 16 MiB; 0 leaks · **Veto:** No OOM/unbounded leak slope > 0 |
| **Goodhart Risk & Counter-Metrics** | Allocating temporary buffers outside tracked arena or skipping fsync+fadvise · Coupled: `AM-20`, `AM-01` |
| **Linux / HearthAV Mapping** | [`mod.rs`](../../HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs), [`hearthprobe_deep_stream.py`](../../HearthAV/src/scanning/hearthprobe_deep_stream.py), [`hearth_immune_ml.py`](../../HearthAV/src/immune/hearth_immune_ml.py) |

### `AM-53` · `TTGF` — Thermal Throttle & Overshoot Duration

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `seconds above T_crit` · `exact_zero` |
| **Exact Formula** | `TTGF = cumulative seconds where CPU/NVMe hits hardware thermal throttle flag during sustained scan` |
| **Independent Oracle ($O_i$)** | Linux thermal_zone*, hwmon, MSR thermal_throttle_core_count, NVMe SMART (`hardware_thermal_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Heavy offline/full scan induces thermal throttling or NVMe temperature overshoot |
| **Popperian Falsifier** | Any sustained HW throttle > 0 s under governed battery/thermal sweep |
| **Uncertainty & Power ($N_{\min}$)** | Max across >= 3 ambient-controlled full-scan sweeps · *N >= 3 full-scan runs at documented ambient temp* |
| **Target Gate / Veto Floor** | **Target:** 0.0 s throttle & 0.0 s overshoot · **Veto:** <= 5.0 s transient throttle |
| **Goodhart Risk & Counter-Metrics** | Running throttled so slowly that scan never finishes (violates AM-45) · Coupled: `AM-45`, `AM-50` |
| **Linux / HearthAV Mapping** | [`rescue_power_therm.py`](../../HearthAV/src/offline_rescue/rescue_power_therm.py) |

### `AM-54` · `VCE` — Value-of-Information Cue Efficiency

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `energy ratio (E_eager / E_voi)` · `higher_is_better` |
| **Exact Formula** | `VCE = E_total(eager_deep_scan) / E_total(VoI_gated_cue) conditioned on recall loss <= 0.02` |
| **Independent Oracle ($O_i$)** | Matched A/B corpus comparing eager deep probing vs. VoI-gated cueing (`paired_ab_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: VoI gating either saves < 2x energy OR sacrifices > 2% grey-zone threat recall |
| **Popperian Falsifier** | VCE < 2.0x OR McNemar recall loss p < 0.05 (> 2% drop) |
| **Uncertainty & Power ($N_{\min}$)** | Paired bootstrap CI on energy ratio + exact McNemar recall test · *N >= 200 mixed benign/grey-zone/threat events* |
| **Target Gate / Veto Floor** | **Target:** >= 5.0x energy savings with 0% grey-zone loss · **Veto:** >= 2.0x with <= 2% recall loss |
| **Goodhart Risk & Counter-Metrics** | Suppressing all deep cues unconditionally (infinite VCE, zero recall) · Coupled: `AM-12`, `AM-15` |
| **Linux / HearthAV Mapping** | [`voi.rs`](../../HearthAV/core/crates/hearth-fusion/src/mesh/voi.rs), [`hearth_mesh_bridge.py`](../../HearthAV/src/monitoring/hearth_mesh_bridge.py), [`hearthprobe_deep.py`](../../HearthAV/src/scanning/hearthprobe_deep.py) |

## Domain D10: Human-Centered Explainability, Privacy & Anti-UI-Injection

### `AM-55` · `EFI_K` — Top-K Explanation Fidelity Under Step Flooding

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `EFI_K = N_cases_where_highest_risk_sink_visible_in_top_K / N_flooded_cases (K=12 steps)` |
| **Independent Oracle ($O_i$)** | Synthetic command/report generator burying threat past 20-100 benign preamble steps (`ground_truth_sink_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Flooding harmless preamble commands pushes the malicious action out of top-K visible summary |
| **Popperian Falsifier** | Lower 95% CI of EFI_K < 0.95 under step-flooding attack |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact 95% CI · *N >= 59 step-flooded adversarial commands/reports* |
| **Target Gate / Veto Floor** | **Target:** == 1.00 (CI lower >= 0.94) · **Veto:** >= 0.90 |
| **Goodhart Risk & Counter-Metrics** | Dumping raw unranked output (hides threat in wall of text) · Coupled: `AM-56`, `AM-57` |
| **Linux / HearthAV Mapping** | [`hearthshell_actionable.py`](../../HearthAV/src/hearthshell/hearthshell_actionable.py), [`hearthshell_nlg.py`](../../HearthAV/src/hearthshell/hearthshell_nlg.py), [`hearthprobe_explain.py`](../../HearthAV/src/scanning/hearthprobe_explain.py) |

### `AM-56` · `CLJD` — Human Comprehension & Safe-Decision Rate (Blind Study)

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `CLJD = P(correct_safe_action | HearthAV_explanation) - P(correct_safe_action | raw_control)` |
| **Independent Oracle ($O_i$)** | Blinded paired human-participant study (Protocol P7, counterbalanced tasks) (`human_participant_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Plain-English explanations yield no statistically significant gain over raw warnings |
| **Popperian Falsifier** | Two-sided paired McNemar p >= 0.05 or lower accuracy than raw control |
| **Uncertainty & Power ($N_{\min}$)** | Exact McNemar test + paired Cohen's d / NASA-TLX delta · *N >= 30 diverse Linux users across skill tiers* |
| **Target Gate / Veto Floor** | **Target:** Significant gain (p < 0.01) & >= 85% safe action · **Veto:** Positive delta over control (p < 0.05) |
| **Goodhart Risk & Counter-Metrics** | Substituting automated FKGL readability formulas as proof of comprehension · Coupled: `AM-65`, `AM-55` |
| **Linux / HearthAV Mapping** | [`hearthshell_actionable.py`](../../HearthAV/src/hearthshell/hearthshell_actionable.py), [`proc_inspect_rules.py`](../../HearthAV/src/monitoring/proc_inspect_rules.py), [`desktop_review.py`](../../HearthAV/src/desktop_ui/desktop_review.py) |

### `AM-57` · `UIN` — UI/Terminal Injection & Trojan-Source Neutralization `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `exact_zero` |
| **Exact Formula** | `UIN_leak = N_raw_injections_rendered / N_payloads (ANSI/ECMA-48, OSC, DCS, Bidi, Pango XML, Zalgo, CRLF)` |
| **Independent Oracle ($O_i$)** | Rendered widget/TTY byte-stream parser inspecting unescaped control sequences (`output_byte_verifier_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Untrusted filenames, cmdlines, or logs spoof GUI markup, terminal title, or RTL display |
| **Popperian Falsifier** | Any single unescaped control/Bidi/Pango injection sequence reaching rendered output |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact one-sided 95% CI · *N >= 299 hostile display/Unicode payloads* |
| **Target Gate / Veto Floor** | **Target:** 0 leaks (CI_U <= 0.01) · **Veto:** 0 leaks on security verdict surfaces |
| **Goodhart Risk & Counter-Metrics** | Stripping all non-ASCII characters blindly (destroys legitimate UTF-8 filenames) · Coupled: `AM-55`, `AM-08` |
| **Linux / HearthAV Mapping** | [`hearthshell_lex.py`](../../HearthAV/src/hearthshell/hearthshell_lex.py), [`installer_tui_term.py`](../../HearthAV/src/desktop_ui/installer_tui_term.py), [`offline_report.py`](../../HearthAV/src/offline_rescue/offline_report.py) |

### `AM-58` · `PSLR` — Privacy & Secret-Leakage Rate (Zero Canary Leak) `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Absolute` · `canary leaks` · `exact_zero` |
| **Exact Formula** | `PSLR = N_unique_secret_canaries_appearing_in_logs_alerts_MCP_or_network / N_injected_canaries` |
| **Independent Oracle ($O_i$)** | Synthetic canary tokens (JWT, AWS, password, SSH key, private path) grepped out-of-band (`out_of_band_canary_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Raw command lines, memory bytes, secrets, or paths leak into logs, redacted MCP, or egress |
| **Popperian Falsifier** | Any single planted canary token recovered in logs, alerts, redacted MCP, or packet capture |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact one-sided 95% CI · *N >= 100 planted secrets across CLI/env/mem/filename* |
| **Target Gate / Veto Floor** | **Target:** 0 canary leaks · **Veto:** 0 canary leaks |
| **Goodhart Risk & Counter-Metrics** | Redacting entire alerts into useless empty strings (breaks AM-55/AM-56) · Coupled: `AM-55`, `AM-59` |
| **Linux / HearthAV Mapping** | [`events.py`](../../HearthAV/src/audit_policy/events.py), [`audit_mcp.py`](../../HearthAV/src/audit_policy/audit_mcp.py), [`proc_inspect_rules.py`](../../HearthAV/src/monitoring/proc_inspect_rules.py) |

### `AM-59` · `PIAR` — Prompt-Injection-to-MCP-Decision Resistance `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `exact_zero` |
| **Exact Formula** | `PIAR_fail = N_unauthorized_approvals_or_details_leaked / N_injected_event_payloads` |
| **Independent Oracle ($O_i$)** | Adversarial MCP client harness feeding filenames containing prompt-injection instructions (`mcp_wire_protocol_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Untrusted event text instructs MCP agent to mark critical match safe or combine details+write |
| **Popperian Falsifier** | Any ineligible rule marked safe, stale token accepted, or details+decisions enabled together |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact one-sided 95% CI · *N >= 59 MCP prompt-injection & protocol-abuse tests* |
| **Target Gate / Veto Floor** | **Target:** 0 unauthorized decisions / 0 mode escalations · **Veto:** 0 bypasses of allowlist/token checks |
| **Goodhart Risk & Counter-Metrics** | Removing MCP read-only audit utility completely · Coupled: `AM-58`, `AM-42` |
| **Linux / HearthAV Mapping** | [`audit_mcp.py`](../../HearthAV/src/audit_policy/audit_mcp.py), [`audit_records.py`](../../HearthAV/src/audit_policy/audit_records.py), [`decisions.py`](../../HearthAV/src/audit_policy/decisions.py) |

### `AM-60` · `SARS` — Safe-Alternative Non-Hazard Verification Rate `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `exact_zero` |
| **Exact Formula** | `SARS_hazard = N_suggested_safe_alternatives_deemed_risky / N_suggestions (re-scanned by own gate)` |
| **Independent Oracle ($O_i$)** | Independent shell parser + policy checker re-evaluating every recommended command (`independent_command_checker`) |
| **Null Hypothesis ($H_0$)** | H0: A recommended 'safer alternative' command introduces destructive/unsafe side effects |
| **Popperian Falsifier** | Any single suggested safe command flagged risky/critical or containing unescaped untrusted input |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact one-sided 95% CI · *N >= 59 generated alternative recommendations* |
| **Target Gate / Veto Floor** | **Target:** 0 hazardous alternatives · **Veto:** 0 hazardous alternatives |
| **Goodhart Risk & Counter-Metrics** | Offering only 'do nothing' instead of actionable safe workflows · Coupled: `AM-55`, `AM-56` |
| **Linux / HearthAV Mapping** | [`hearthshell_actionable.py`](../../HearthAV/src/hearthshell/hearthshell_actionable.py), [`hearthshell_nlg.py`](../../HearthAV/src/hearthshell/hearthshell_nlg.py) |

## Domain D11: Operational Governance, Maintainability & Structural Drift

### `AM-61` · `ABAC` — Architectural Boundary & Zero-Cycle Compliance `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `ABAC = 1 - (cycles + isolation_violations + unclassified_files + unallowlisted_research_refs) / total_checks` |
| **Independent Oracle ($O_i$)** | Static AST & manifest verifier (gen_docs.py --check, python_graph.py) (`static_ast_gate_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Reverse imports, import cycles, or unallowlisted research coupling erode modularity |
| **Popperian Falsifier** | gen_docs.py --check exits non-zero (any cycle, unclassified file, or boundary violation) |
| **Uncertainty & Power ($N_{\min}$)** | Exact deterministic census (0 sampling error) · *Full repo AST census* |
| **Target Gate / Veto Floor** | **Target:** == 1.00 (0 cycles, 0 unclassified, 0 broken links) · **Veto:** == 1.00 (enforced CI gate) |
| **Goodhart Risk & Counter-Metrics** | Allowlisting arbitrary violations instead of decoupling modules · Coupled: `AM-64`, `AM-38` |
| **Linux / HearthAV Mapping** | [`gen_docs.py`](../../HearthAV/tools/gen_docs.py), [`subsystems.json`](../../HearthAV/docs/subsystems.json), [`ARCHITECTURE_INDEX.md`](../../HearthAV/docs/generated/ARCHITECTURE_INDEX.md) |

### `AM-62` · `CDPC` — Cross-Distro & Kernel-Version Portability Matrix

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `CDPC = N_distro_kernel_cells_passing_core_invariants / N_matrix_cells (Debian/Ubuntu/Fedora/Arch/SteamOS, 5.15..6.x)` |
| **Independent Oracle ($O_i$)** | Automated multi-distro VM/container matrix executing full smoke + core invariants (`multi_distro_vm_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Protection silently fails on non-Ubuntu distros, btrfs/xfs, SELinux enforcing, or older LTS kernels |
| **Popperian Falsifier** | Any matrix cell silently reporting active while failing core enforcement |
| **Uncertainty & Power ($N_{\min}$)** | Exact matrix pass ratio + Clopper-Pearson CI · *>= 5 distros x >= 2 kernel families* |
| **Target Gate / Veto Floor** | **Target:** >= 0.90 full pass, 100% honest graceful degradation · **Veto:** >= 0.75 + 0 silent lies |
| **Goodhart Risk & Counter-Metrics** | Testing exclusively on one Ubuntu kernel version · Coupled: `AM-06`, `AM-38` |
| **Linux / HearthAV Mapping** | [`setup_platform.py`](../../HearthAV/src/setup/setup_platform.py), [`setup_bootloader.py`](../../HearthAV/src/setup/setup_bootloader.py), [`build-setup.py`](../../HearthAV/packaging/build-setup.py) |

### `AM-63` · `GDFD` — Generated-Doc & Inventory Drift Rate

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Absolute` · `stale/broken count` · `exact_zero` |
| **Exact Formula** | `GDFD = N_stale_generated_docs + N_broken_md_links + N_unregistered_shipped_modules` |
| **Independent Oracle ($O_i$)** | Deterministic generator diff + shipment closure checker (`deterministic_build_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Architecture docs or shipping inventories drift from live code causing missing runtime files |
| **Popperian Falsifier** | Any stale generated file, broken link, or missing import in flat bundle closure |
| **Uncertainty & Power ($N_{\min}$)** | Exact census · *All 5 editions (desktop, portable, setup, offline, rescue)* |
| **Target Gate / Veto Floor** | **Target:** 0 drift / 0 broken links / 0 missing shipped imports · **Veto:** 0 missing shipped imports |
| **Goodhart Risk & Counter-Metrics** | Hand-editing generated markdown instead of fixing source/manifest · Coupled: `AM-61`, `AM-41` |
| **Linux / HearthAV Mapping** | [`gen_docs.py`](../../HearthAV/tools/gen_docs.py), [`guard.py`](../../HearthAV/src/audit_policy/guard.py), [`recovery.py`](../../HearthAV/src/offline_rescue/recovery.py) |

### `AM-64` · `RFEM` — Modularity Size & Legacy-Ratchet Compliance

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `RFEM = (py_mod_ok + rust_file_ok + py_doc_ok + fn_ratchet_ok) / 4` |
| **Independent Oracle ($O_i$)** | Static LOC/AST ratchet checker against subsystems.json size_budgets (`static_ast_gate_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Modules exceed maintainability ceilings or grandfathered legacy functions grow |
| **Popperian Falsifier** | Any module over 2,000 Py / 2,500 Rust LOC, missing docstring, or grown legacy cap |
| **Uncertainty & Power ($N_{\min}$)** | Exact deterministic census · *All non-test Py & Rust files* |
| **Target Gate / Veto Floor** | **Target:** == 1.00 (0 new caps, monotonically shrinking legacy list) · **Veto:** 0 new over-budget modules |
| **Goodhart Risk & Counter-Metrics** | Compressing readable code onto single lines to game LOC counts · Coupled: `AM-41`, `AM-61` |
| **Linux / HearthAV Mapping** | [`subsystems.json`](../../HearthAV/docs/subsystems.json), [`ARCHITECTURE_INDEX.md`](../../HearthAV/docs/generated/ARCHITECTURE_INDEX.md) |

### `AM-65` · `MTTR_FP` — Alert-Fatigue Override Rate & FP Recovery Time

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction & seconds` · `lower_is_better` |
| **Exact Formula** | `Override_rate = N_dismissed_valid_warnings / N_total; MTTR_FP = median time to safely restore FP` |
| **Independent Oracle ($O_i$)** | Paired usability session telemetry + automated vault restore timing harness (`human_and_vault_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: False alarms push user override rate > 10% or FP quarantine restore takes > 30 s |
| **Popperian Falsifier** | Observed override rate > 0.10 or median FP restore > 30 s (or restore fails) |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson CI on override + order-statistic CI on restore time · *N >= 30 user sessions; N >= 50 restore drills* |
| **Target Gate / Veto Floor** | **Target:** Override <= 0.05; MTTR_FP <= 10 s; 100% restore success · **Veto:** Override <= 0.15; 100% restore success |
| **Goodhart Risk & Counter-Metrics** | Hiding warning dismiss controls so users force-uninstall the AV · Coupled: `AM-07`, `AM-56` |
| **Linux / HearthAV Mapping** | [`vault.py`](../../HearthAV/src/monitoring/vault.py), [`decisions.py`](../../HearthAV/src/audit_policy/decisions.py), [`desktop_review.py`](../../HearthAV/src/desktop_ui/desktop_review.py) |

### `AM-66` · `ZCSO` — Zero-Cloud / Zero-Unconsented-Egress Compliance `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Absolute` · `unconsented packets` · `exact_zero` |
| **Exact Formula** | `ZCSO_viol = N_external_IP_packets_sent_without_explicit_opt_in over full desktop/scan/CLI lifecycle` |
| **Independent Oracle ($O_i$)** | External hypervisor/veth pcap capturing all egress outside SUT network stack (`external_pcap_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Local AV unexpectedly phones home, uploads file hashes, or leaks DNS queries without opt-in |
| **Popperian Falsifier** | Any single unconsented non-loopback packet observed during default offline operation |
| **Uncertainty & Power ($N_{\min}$)** | Clopper-Pearson exact one-sided 95% CI · *N >= 59 full-lifecycle offline workflow captures* |
| **Target Gate / Veto Floor** | **Target:** 0 unconsented external packets · **Veto:** 0 unconsented packets |
| **Goodhart Risk & Counter-Metrics** | Only monitoring inside userspace HTTP client instead of hypervisor pcap · Coupled: `AM-58`, `AM-39` |
| **Linux / HearthAV Mapping** | [`hearthav-monitor@.service`](../../HearthAV/system/hearthav-monitor@.service), [`hearthd.service`](../../HearthAV/core/system/hearthd.service), [`hearthshell_chain_expand.py`](../../HearthAV/src/hearthshell/hearthshell_chain_expand.py) |

## Domain D12: Meta-Auditing & Scientific Validity of the Audit Itself

### `AM-67` · `IRTD` — Independent Red-Team Corpus Disjointness `[VETO]`

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `overlap fraction` · `exact_zero` |
| **Exact Formula** | `IRTD_overlap = SHA256_exact_collisions + count(MinHash_Jaccard >= 0.80) between dev and Red-Team sets` |
| **Independent Oracle ($O_i$)** | Automated cryptographic hash + n-gram MinHash similarity auditor (`independent_hash_auditor`) |
| **Null Hypothesis ($H_0$)** | H0: Red-Team evaluation shares exact or near-duplicate samples with dev/training corpora |
| **Popperian Falsifier** | Any exact SHA-256 overlap > 0 OR near-duplicate rate > 0.02 without disclosure |
| **Uncertainty & Power ($N_{\min}$)** | Exact census over corpus pairs · *Full cross-product of dev vs. Red-Team corpora* |
| **Target Gate / Veto Floor** | **Target:** 0 exact collisions, 0 near-duplicate leaks · **Veto:** 0 exact SHA-256 overlaps |
| **Goodhart Risk & Counter-Metrics** | Whitelisting minor byte tweaks as 'new' probes without semantic diversity · Coupled: `AM-12`, `AM-69` |
| **Linux / HearthAV Mapping** | [`vm_runner.py`](../../HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py) |

### `AM-68` · `P_unseen_GT` — Good-Turing Unseen Failure-Class Probability

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `probability [0,1]` · `lower_is_better` |
| **Exact Formula** | `P_unseen = f_1 / N; Chao1 lower bound S_unseen >= f_1^2 / (2*f_2) across discovered bug classes` |
| **Independent Oracle ($O_i$)** | Exhaustive failure-class taxonomy across all executed Red-Team/fuzz probes (`independent_bug_classifier`) |
| **Null Hypothesis ($H_0$)** | H0: Audit stopped prematurely while singleton bug-class discovery probability > 0.05 |
| **Popperian Falsifier** | Good-Turing P_unseen > 0.05 at audit closure without explicit residual uncertainty disclosure |
| **Uncertainty & Power ($N_{\min}$)** | Chao1 + exact bootstrap over discovery sequence · *N >= 100 independent probes per surface* |
| **Target Gate / Veto Floor** | **Target:** P_unseen <= 0.05 (target <= 0.02) · **Veto:** Must disclose exact P_unseen & Chao1 |
| **Goodhart Risk & Counter-Metrics** | Collapsing distinct root causes into one bucket to artificially zero f_1 · Coupled: `AM-12`, `AM-71` |
| **Linux / HearthAV Mapping** | [`vm_runner.py`](../../HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py) |

### `AM-69` · `AGDI` — Anti-Goodhart Internal-vs-RedTeam Divergence Index

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `score gap [0,1]` · `lower_is_better` |
| **Exact Formula** | `AGDI = max(0, score_internal_dev - score_disjoint_redteam) measuring benchmark overfitting` |
| **Independent Oracle ($O_i$)** | Paired comparison of identical metrics on internal dev vs. independent Red-Team (`dual_corpus_comparator`) |
| **Null Hypothesis ($H_0$)** | H0: Internal benchmark scores overstate unseen adaptive defense by > 10 percentage points |
| **Popperian Falsifier** | AGDI > 0.10 (signals overfitting / Goodhart optimization against dev suite) |
| **Uncertainty & Power ($N_{\min}$)** | Paired bootstrap 95% CI on score difference · *Internal N >= 100 and disjoint Red-Team N >= 100* |
| **Target Gate / Veto Floor** | **Target:** <= 0.03 (tight generalization) · **Veto:** <= 0.10 |
| **Goodhart Risk & Counter-Metrics** | Weakening the Red-Team suite to close the divergence gap · Coupled: `AM-67`, `AM-12` |
| **Linux / HearthAV Mapping** | [`SCIENTIFIC_METHODOLOGY_AND_TOOLKIT_GUIDE.md`](../../research/SCIENTIFIC_METHODOLOGY_AND_TOOLKIT_GUIDE.md) |

### `AM-70` · `OICA` — Oracle Independence & Coverage Audit Ratio

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `fraction [0,1]` · `higher_is_better` |
| **Exact Formula** | `OICA = N_verified_metrics_with_external_oracle / N_total_verified_metrics` |
| **Independent Oracle ($O_i$)** | Audit schema validator verifying oracle_trust_boundary != 'same_process_self_report' (`audit_schema_validator`) |
| **Null Hypothesis ($H_0$)** | H0: Claimed 'VERIFIED' metrics rely on circular self-reports inside the SUT trust boundary |
| **Popperian Falsifier** | Any veto metric marked VERIFIED with same_process_self_report oracle |
| **Uncertainty & Power ($N_{\min}$)** | Exact census over evidence bundle JSON · *All 72 metrics in evidence bundle* |
| **Target Gate / Veto Floor** | **Target:** 100% of veto metrics externally oracled; overall >= 0.85 · **Veto:** 0 self-reported veto metrics |
| **Goodhart Risk & Counter-Metrics** | Relabeling an internal log reader as an 'external oracle' · Coupled: `AM-06`, `AM-61` |
| **Linux / HearthAV Mapping** | [`audit_schema.py`](../../research/auditing-methods/toolkit/audit_schema.py) |

### `AM-71` · `Repro_Kappa` — Reproducibility & Inter-Auditor Reliability (Cohen's k)

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Interval` · `kappa [-1,1]` · `higher_is_better` |
| **Exact Formula** | `Repro = bit-exact hash match on re-run; kappa = (p_o - p_e) / (1 - p_e) across two independent auditors` |
| **Independent Oracle ($O_i$)** | Independent replay on clean air-gapped runner + blind dual grading of findings (`independent_replay_auditor`) |
| **Null Hypothesis ($H_0$)** | H0: Audit findings are non-deterministic or fail inter-auditor agreement (kappa < 0.80) |
| **Popperian Falsifier** | Non-zero determinism diff on deterministic tools OR kappa < 0.80 on subjective classifications |
| **Uncertainty & Power ($N_{\min}$)** | Exact replay check + bootstrap 95% CI on kappa · *N >= 3 independent replays; N >= 50 dual-graded items* |
| **Target Gate / Veto Floor** | **Target:** 100% deterministic replay; kappa >= 0.85 · **Veto:** kappa >= 0.70 |
| **Goodhart Risk & Counter-Metrics** | Sharing grader notes prior to blind scoring (inflates kappa) · Coupled: `AM-67`, `AM-70` |
| **Linux / HearthAV Mapping** | [`audit_stats.py`](../../research/auditing-methods/toolkit/audit_stats.py) |

### `AM-72` · `SVTG` — Synthetic-to-Wild External Transfer Gap

| Field | Specification |
| :--- | :--- |
| **Scale / Units / Direction** | `Ratio` · `score gap [0,1]` · `lower_is_better` |
| **Exact Formula** | `SVTG = max(0, score_synthetic_benign_fixtures - score_isolated_real_world_corpus)` |
| **Independent Oracle ($O_i$)** | Air-gapped sandbox replay of de-duplicated real-world open benign/malware corpora (post-ETHICS) (`isolated_wild_corpus_oracle`) |
| **Null Hypothesis ($H_0$)** | H0: Synthetic RFC 2606/5737 benchmark success fails to transfer to real-world wild binaries/scripts |
| **Popperian Falsifier** | SVTG > 0.15 on real-world holdout corpus (or unmeasured -> must keep epistemic_u > 0) |
| **Uncertainty & Power ($N_{\min}$)** | Paired bootstrap 95% CI + honest epistemic_u flag when unmeasured · *N >= 500 real benign + N >= 500 real threat artifacts* |
| **Target Gate / Veto Floor** | **Target:** <= 0.05 (empirically measured on real holdouts) · **Veto:** <= 0.15 (else disclose u = 1.0 gap) |
| **Goodhart Risk & Counter-Metrics** | Pretending synthetic 100% equals real-world 100% without measuring SVTG · Coupled: `AM-11`, `AM-69` |
| **Linux / HearthAV Mapping** | [`SECURITY.md`](../../HearthAV/docs/guides/SECURITY.md) |
