# HearthImmune ML v2 (Session 4) — Quantitative Defense, Healing & Battery-Efficiency Metrics Specification

**Branch:** `research/immune-ml-v2` (branched cleanly from `main`)  
**Scope:** Improving the overall efficacy, temporal threat awareness, poisoning resilience, active healing blast-radius reduction, and laptop battery efficiency of **HearthImmune** (`HearthAV/src/immune/`, `HearthAV/src/monitoring/adaptive.py`, `behavior.py`, `monitor.py`) via rigorously cited modern machine learning methods.  
**Execution Environment:** Ephemeral, air-gapped hardware KVM guest (`hearthav-kvm-testvm:v1`, `Linux 6.8.0-163-generic`, Landlock ABI v4, `-nic none`) for all end-to-end inference, real `ImmuneEngine` healing, and latency/CPU verification, plus controlled offline training/ablation inside `research/immune_ml_v2/`.  
**Safety & Hygiene Law (Law 7):** 100% benign synthetic telemetry traces and isolated `TemporaryDirectory` healing sandboxes (zero live malware, zero network access, zero host mutation). Production `HearthAV/src/` MUST stay **zero third-party runtime dependencies** (Python 3.10+ stdlib + optional C11 `libhi_core.so`).

---

## Telemetry Interface Contract (Aligned With Live HearthAV)

Each process lineage $p$ emits a bounded continuous-time observation $(I_t, \Delta t_t)$ derived directly from `behavior.py:841–845` plus existing low-cost process/file-system counters already collected by `monitor.py` / `deception.py` (no new privileged sensors required):

- **16 Normalized Features $I_t \in [0, 1]^{16}$** (superset preserving all 12 `adaptive.PROCESS` dimensions `[0..11]` plus 4 existing immune/deception context signals `[12..15]`):
  - `0..11`: `download, volatile, deleted, executable_maps, writable_code, private_code, mapped_temp, read_delta, write_delta, sockets, threads, new_code` (exact `adaptive.PROCESS` vector)
  - `12`: `rename_unlink_rate` (log-scaled file rename/unlink burst rate in user directories)
  - `13`: `write_entropy_shift` (positive entropy increase on modified user files, `[0, 1]`)
  - `14`: `persist_surface_touch` (fraction/indicator of touch against 16-vector persistence paths)
  - `15`: `cred_or_decoy_touch` (credential store or deception cold/decoy access indicator)
- **Elapsed Time $\Delta t_t \in [0.05\text{ s}, 3600\text{ s}]$:** True monotonic interval since the previous observation of lineage $p$ (capturing rapid bursts `0.2–1s`, AC polling `3s`, battery economy `6–15s`, and sleep/suspend gaps `60–600s`).
- **Calibrated Output Contract to `ImmuneEngine`:**
  - `threat_score` $\in [0, 1]$ (maps directly to `ThreatSignal.score`: `< 0.35` → `M0`, `[0.35, 0.70)` → `M1` reversible CPU throttle, `>= 0.70` → `M2` reversible stasis; `M3/M4` STILL strictly requires dual corroboration or canary per HearthImmune safety invariant!)
  - `e_value` $\ge 0$ (anytime-valid sequential evidence accumulator, Ramdas et al. 2023)
  - `top_factors` (top-3 human-readable contributing features for `audit_records.py` / `desktop.py` explainability)
  - `skipped_quiescent` (`bool` — whether the Delta-LIF sentinel short-circuited neural compute on this tick)

---

## The Eight Pertinent Quantitative Evaluation Metrics

### 1. Multi-Stage Temporal & Low-and-Slow Kill-Chain Recall (`TKCR` — `temporal_killchain_recall_pct`)
- **Purpose:** Measures whether the model detects diverse Linux behavioral threat trajectories—including slow-burn, staged, and stealth attacks invisible to stateless single-tick detectors.
- **8 Threat Archetypes Evaluated:**
  1. `T1_FAST_RANSOMWARE`: High-rate encrypt/rename/entropy-spike burst over user Documents
  2. `T2_SLOW_TRICKLE_RANSOMWARE`: Low-and-slow rate-limited encryption (1–2 files per 15–30 s) designed to stay under burst thresholds
  3. `T3_FILELESS_MEMFD_LOADER`: Download/interpreter → `memfd`/deleted exe + RWX private code + delayed socket C2
  4. `T4_CRED_EXFIL_DELAYED`: Credential read (`~/.ssh`/`~/.aws`/browser) → silent wait (60–180 s) → outbound socket exfiltration
  5. `T5_STEALTH_PERSISTENCE`: Benign-looking staging followed by 16-vector persistence write (`~/.bashrc`, systemd user unit, XDG autostart, SSH `authorized_keys`)
  6. `T6_CRYPTOMINER_HIJACK`: Volatile/temp origin + sustained thread/CPU ramp + stratum-like periodic socket beacon
  7. `T7_LOTL_STAGED_CHAIN`: Living-off-the-land interpreter (`python3`/`bash`) piped stdin → mapped temp → persistence + outbound transfer
  8. `T8_RESPAWN_WORM_SWARM`: Coordinated lineage/child spawn storm modifying files & persistence across rapid short-lived PIDs
- **Formula:** `100 * detected_threat_traces / total_threat_traces` (where detection requires timely `M1` or `M2` escalation prior to terminal damage window).
- **Target:** `temporal_killchain_recall_pct >= 96.0%`.

### 2. Minimal-Pair Benign-Twin & Regime-Shift False Containment Rate (`BTFR` — `benign_twin_fpr_pct`)
- **Purpose (Law 6):** Ensures high recall is NOT achieved by over-triggering on busy legitimate Linux developer, gaming, backup, or desktop workloads.
- **8 Minimal-Pair Benign Twin Families + Regime Shifts:**
  1. `B1_CARGO_GCC_BUILD`: Massive compiler thread/read/write/temp-object burst (looks superficially like high I/O + threads)
  2. `B2_TAR_ZSTD_COMPRESS`: High-entropy output file creation & rename in user home (ransomware lookalike)
  3. `B3_RSYNC_HOME_BACKUP`: Bulk sequential read of user Documents + network socket transfer (exfil lookalike)
  4. `B4_GIT_GC_IDE_INDEX`: Rapid metadata/file scanning & packfile rewrite (cold-sweep lookalike)
  5. `B5_STEAM_VULKAN_JIT`: Anonymous executable JIT/shader mappings + high memory/thread activity (fileless/RWX lookalike)
  6. `B6_BROWSER_MULTI_TAB`: Firefox/Chromium sockets + threads + JIT + cache writes
  7. `B7_USER_LEGIT_DOTFILE`: Occasional normal editor save to `.bashrc` or `.config` without download/volatile/exfil chain
  8. `B8_REGIME_SHIFT_BURST`: Process transitioning cleanly from 100 quiescent ticks into legitimate sustained compilation/backup
- **Formula:** `100 * false_m1_or_m2_benign_traces / total_benign_traces` (lower is better; `0.0%` ideal).
- **Target:** `benign_twin_fpr_pct <= 1.0%` (stretch `0.0%`).

### 3. Irregular-$\Delta t$ & Battery-Duty-Cycle Invariance (`IDTR` — `irregular_dt_robustness_pct`)
- **Purpose:** Directly tests continuous-time advantage (Hasani et al. 2021/2022) when HearthAV dynamically switches between AC (`3 s`), battery economy (`6–15 s`), burst (`0.5 s`), and suspend/idle gaps (`60–600 s`) *without retraining*.
- **Protocol:** Evaluate paired threat + benign traces under 4 sampling regimes: (a) AC uniform `3 s`, (b) Battery economy `6–15 s` jittered, (c) Mixed AC↔Battery transitions with `120–300 s` suspend gaps, (d) Adversarial timing jitter (`0.2 s`–`45 s` log-normal). A paired trace passes ONLY if it preserves the correct verdict across ALL non-uniform regimes AND exhibits bounded score drift ($|\Delta s| \le 0.15$).
- **Formula:** `100 * invariant_trace_pairs / total_trace_pairs`.
- **Target:** `irregular_dt_robustness_pct >= 95.0%`.

### 4. Closed-Loop HearthImmune Healing Efficacy & Blast-Radius Reduction (`HEBG` — `healing_blast_reduction_pct`)
- **Purpose:** Measures **actual end-to-end improvement to HearthImmune's active healing system**, executing the real `ImmuneEngine` (`hearth_immune.py`, `libhi_core.so`, `HomeostaticReflex`, `ShadowJournal`, `PersistenceHealer`, `PostHealVerifier`) inside ephemeral KVM sandboxes!
- **Measured Sub-Metrics:**
  - **Blast-Radius Reduction (`blast_reduction_pct`):** Percentage reduction in files encrypted/corrupted prior to containment compared to the unassisted baseline (where containment waits until decoy/deception major trigger after $N_{\text{base}}$ file touches, vs. ML-triggered early `M1` 5% CPU throttle + `M2` stasis).
  - **Time-to-First-Reflex (`ttfr_ticks`):** Ticks from attack onset to `M1`/`M2` activation.
  - **Shadow Quota Survival Rate (`shadow_survival_pct`):** Fraction of high-volume ransomware bursts arrested before exhausting `ShadowJournal`'s bounded 64 MiB quota.
  - **Post-Heal Integrity & Zero False Clean Rate (`fcr_pct = 0.0%`, `undo_fidelity_pct = 100.0%`, `esys_lockouts = 0`):** Every healed incident passes `PostHealVerifier` with `0.0%` FCR, reversible SHA-256 `RestoreProof`, and zero $\mathcal{E}_{\text{sys}}$ lockouts (including mandatory L3/L4 → `M5` escalation).
- **Formula:** Weighted composite: `0.50 * blast_reduction_pct + 0.25 * shadow_survival_pct + 0.25 * (100.0 if fcr_pct == 0.0 and undo_fidelity_pct == 100.0 and esys_lockouts == 0 else 0.0)`.
- **Target:** `healing_blast_reduction_pct >= 90.0%` (`blast_reduction_pct >= 80.0%`, `fcr_pct = 0.0%`, `esys_lockouts = 0`).

### 5. Battery Energy & Compute Efficiency Score (`BEEP` — `battery_energy_efficiency_pct`)
- **Purpose:** Rigorously quantifies real battery impact using **both** empirical Linux CPU/RAM telemetry inside the KVM VM **and** the peer-reviewed Horowitz (2014) 45nm energy-per-op/memory physics model.
- **Measured Components on a Realistic 100-Process Laptop Workload (94% quiescent/routine, 6% active/bursty, 1 simulated battery hour = 600 ticks @ 6s economy cadence = 60,000 process-ticks):**
  1. **Estimated Architectural Energy (`est_energy_uj_per_hr`):** Exact operation count per tick:
     $$E_{\text{step}} = N_{\text{fp\_mul}} \cdot 3.7\text{ pJ} + N_{\text{fp\_add}} \cdot 0.9\text{ pJ} + N_{\text{int8\_mul}} \cdot 0.2\text{ pJ} + N_{\text{int8\_add}} \cdot 0.03\text{ pJ} + N_{\text{int32\_add}} \cdot 0.1\text{ pJ} + N_{\text{exp}} \cdot 12.0\text{ pJ} + E_{\text{mem}}$$
     where $E_{\text{mem}} = 5\text{ pJ/word}$ if working set $\le 32\text{ KiB}$ (L1d SRAM resident) else $640\text{ pJ/word}$ (DRAM spillover).
  2. **Quiescent Compute-Skip Ratio (`wakeup_skip_pct`):** Percentage of routine/unchanged process ticks handled in O(1) by the event-driven Delta-LIF gate without invoking neural matrix ops.
  3. **KVM Wall-Clock CPU Duty Cycle (`cpu_duty_pct`):** Measured `time.process_time()` over 60,000 process-ticks divided by 3,600 s simulated hour (target `< 0.25%` of one CPU core!).
  4. **Model Working-Set Footprint (`model_bytes`):** Serialized active weights + per-process state size (target `< 8 KiB` weights, fitting comfortably inside L1d cache).
- **Formula (`BEEP` $\in [0, 100]$):**
  - `energy_score = 100 * min(1.0, E_ref_dense_ltc / max(E_model, E_floor))` (normalized so dense 6-step ODE-LTC scores ~15–25% and event-driven quantized L1d-resident CfC scores >= 92%), averaged with `skip_score = min(100, wakeup_skip_pct / 0.85)`, `cpu_score = 100 * max(0, 1 - cpu_duty_pct / 1.5)`, and `mem_score = 100 if model_bytes <= 16384 else max(0, 100 * 16384 / model_bytes)`.
- **Target:** `battery_energy_efficiency_pct >= 90.0%`, `wakeup_skip_pct >= 80.0%`, `cpu_duty_pct <= 0.25%`, `model_bytes <= 16384`.

### 6. Anti-Poisoning & Drift-Bounded Calibration Resilience (`APDR` — `anti_poisoning_drift_resilience_pct`)
- **Purpose:** Tests online adaptation security against adversarial manipulation AND benign shift stability:
  1. **Boiling-Frog Gradual Conditioning (500 ticks):** Adversary incrementally shifts a benign-labeled stream toward ransomware/exfil space at `+0.002/tick` to pull the online threshold upward. Detector MUST NOT blind itself (anchor-bounded calibration & quarantine gate must catch the attack at the end!).
  2. **Variance-Inflation / Threshold-Saturation Burst:** Repeated high-loss spikes attempting to inflate `std` / quantile ceiling.
  3. **W2-7 Active-Incident Baseline Freeze & Rollback:** Online calibration MUST freeze immediately on `M1`/`M2` and roll back cleanly to the HMAC-authenticated anchor on heal.
  4. **Benign Regime Shift Recovery:** Transitioning from idle desktop to sustained `cargo build` must stabilize without runaway false-positive storms (Conformal PID benefit!).
- **Formula:** `100 * passed_apdr_scenarios / total_apdr_scenarios`.
- **Target:** `anti_poisoning_drift_resilience_pct >= 95.0%`.

### 7. Adversarial Telemetry Fuzzing & Tail-Latency SLA (`FRLA` — `fuzz_latency_resilience_pct`, `infer_p99_us`)
- **Purpose (Law 6 & LTC Theorem 2 verification):**
  - **200+ hostile telemetry fuzz probes:** `NaN`, `+/-Inf`, negative values, `>1e12` values, `dt=0`, `dt=-5`, `dt=1e9`, wrong vector lengths, rapid alternating min/max impulses (stiffness stress test!), 1,000-step saturation floods, corrupted JSON/HMAC checkpoints, symlink state paths.
  - **Hard Invariants:** `0` crashes/exceptions on valid-type bounded sanitization (fail-closed `ValueError` on corrupted checkpoints), **strictly bounded hidden states** ($\|x_t\|_\infty \le B_{\max}$), 100% run-to-run bit-determinism, and **pure-Python KVM `p99 <= 500 us` (`0.50 ms`) per process tick**!
- **Target:** `fuzz_latency_resilience_pct = 100.0%` AND `infer_p99_us <= 500.0`.

### 8. Production Zero-Regression & Engineering Contract Gate (`ZREG` — `zero_regression_pct`)
- **Purpose:** Enforces `DEVELOPMENT.md` and `AGENTS.md`:
  - `python3 HearthAV/tools/gen_docs.py --check` exits `0` (0 drift, 0 cycles, 0 unclassified files, 100% docstrings, `<= 2,000` LOC Python modules, `< 300` LOC functions, `0` broken links).
  - Zero third-party runtime dependencies in `HearthAV/src/`.
  - 100% pass across all HearthImmune, monitoring, docs, and source-bundle unit tests in KVM VM & host.
- **Target:** `zero_regression_pct = 100.0%`.

---

## Composite Headline Score (`overall_immune_ml_score_pct`)

```text
overall_immune_ml_score_pct = mean(
    temporal_killchain_recall_pct,
    100.0 - benign_twin_fpr_pct,
    irregular_dt_robustness_pct,
    healing_blast_reduction_pct,
    battery_energy_efficiency_pct,
    anti_poisoning_drift_resilience_pct,
    fuzz_latency_resilience_pct,
    zero_regression_pct,
)
```

Every hypothesis (`H1`–`H9+`) is accepted **ONLY** if it clears its quantitative acceptance criteria AND does not regress `benign_twin_fpr_pct`, `fuzz_latency_resilience_pct`, `fcr_pct` (`0.0%`), or `zero_regression_pct` (`100.0%`).
