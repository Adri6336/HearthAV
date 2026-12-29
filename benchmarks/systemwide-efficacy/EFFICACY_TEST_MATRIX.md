# Complete 72-Metric Systemwide Efficacy Test Matrix (`D1`–`D12`)

Auto-generated from [`../../HearthAV/tools/audit_lab/catalog.json`](../../HearthAV/tools/audit_lab/catalog.json) so every symbol, veto flag, direction, oracle boundary, minimum sample guidance, veto floor, and target gate matches live HearthAudit v1 validation verbatim.

## Statistical Power Reference Table (Zero Observed Failures `k = 0`, One-Sided 95% Clopper–Pearson)

| Upper Failure Rate Bound (`CI95_U`) | Minimum Independent Sample Size (`N_min`) | Formula `ceil(ln(0.05) / ln(1 - p))` |
| :---: | :---: | :--- |
| `<= 5.0%` (`0.05`) | **`59`** | Standard smoke / fault-injection floor |
| `<= 1.0%` (`0.01`) | **`299`** | Minimal-pair twin & LangSec differential target |
| `<= 0.1%` (`0.001`) | **`2,995`** | `AM-07` at `pi = 1e-3`, EVT tail latency |
| `<= 0.01%` (`0.0001`) | **`29,957`** | `AM-07` real benign fleet at `pi = 1e-4` |

## Domain Coverage Summary

| Domain | Name | `S0/S1` Automated | External / KVM / Rust | Axiom A8 Locked |
| :---: | :--- | :---: | :---: | :---: |
| `D1` | Telemetry Completeness, Kernel Observability & Cross-View Truth | 0/6 | 6/6 | 0 |
| `D2` | Detection Efficacy Under Realistic Base Rates & Adaptive AI Adversaries | 3/6 | 3/6 | 2 |
| `D3` | Statistical Calibration, Anytime-Valid Inference & Uncertainty Quantification | 5/6 | 1/6 | 0 |
| `D4` | Static, Streaming, LangSec & AI/ML Supply-Chain Inspection | 5/6 | 1/6 | 0 |
| `D5` | Live Memory, Process Identity & Execution-Time Containment | 0/6 | 6/6 | 0 |
| `D6` | Network Defense, Encrypted Agentic C2 & Active Deception | 0/6 | 6/6 | 0 |
| `D7` | Self-Protection, Confinement, Trust Boundaries & Cryptographic Integrity | 4/6 | 2/6 | 0 |
| `D8` | Hardware Root-of-Trust, Offline Forensics & Active Recovery | 1/6 | 5/6 | 0 |
| `D9` | Energy Physics, Silicon Efficiency, Latency & Thermal Governance | 2/6 | 4/6 | 2 |
| `D10` | Human-Centered Explainability, Privacy & Anti-UI-Injection | 5/6 | 1/6 | 1 |
| `D11` | Operational Governance, Maintainability & Structural Drift | 5/6 | 1/6 | 1 |
| `D12` | Meta-Auditing & Scientific Validity of the Audit Itself | 1/6 | 5/6 | 1 |

## Full 72-Metric Matrix

### `D1` — Telemetry Completeness, Kernel Observability & Cross-View Truth

| ID | Symbol | Veto | Direction | Oracle Trust Boundary | Automation Tier | Stage / Protocol | Axiom A8 | Min Sample | Veto Floor | Target Gate |
| :---: | :--- | :---: | :--- | :--- | :--- | :--- | :---: | :--- | :--- | :--- |
| `AM-01` | `KELR` | **YES** | `lower_is_better` | `external_hypervisor_oracle` | External / KVM / Rust | `protocols/P1_HYPERVISOR_KERNEL_ORACLE.md` | Open/Automated | N >= 1,000 generated kernel events per burst tier | <= 0.01 at nominal load and 0% silent drops | <= 0.001 (nominal); <= 0.01 (10k/s storm) with 100% explicit gap signaling |
| `AM-02` | `CVDR` | **YES** | `higher_is_better` | `external_raw_image_oracle` | External / KVM / Rust | `protocols/P1_HYPERVISOR_KERNEL_ORACLE.md` | Open/Automated | N >= 59 planted discrepancies (299 for 99% power) | >= 0.90 | >= 0.98 (95% CI lower >= 0.95) |
| `AM-03` | `AKBR` | no | `higher_is_better` | `independent_kernel_tracer` | External / KVM / Rust | `protocols/P1_HYPERVISOR_KERNEL_ORACLE.md` | Open/Automated | N >= 60 events per primitive family | >= 0.75 | >= 0.95 |
| `AM-04` | `IBTI` | no | `higher_is_better` | `harness_ground_truth_dag` | External / KVM / Rust | `protocols/P1_HYPERVISOR_KERNEL_ORACLE.md` | Open/Automated | N >= 100 multi-hop causal chains | >= 0.90 | == 1.00 (CI lower >= 0.96) |
| `AM-05` | `ECUM` | no | `lower_is_better` | `external_hypervisor_oracle` | External / KVM / Rust | `protocols/P1_HYPERVISOR_KERNEL_ORACLE.md` | Open/Automated | N >= 50 suspend/resume/skew transitions | <= 5.0 s error | <= 0.5 s error and 0 silent TTL resets |
| `AM-06` | `CDCS` | **YES** | `higher_is_better` | `fault_injection_controller` | External / KVM / Rust | `protocols/P1_HYPERVISOR_KERNEL_ORACLE.md` | Open/Automated | N >= 59 distinct fault injections | >= 0.99 (0 critical sensor silent fails) | == 1.00 (0 silent blind spots) |

### `D2` — Detection Efficacy Under Realistic Base Rates & Adaptive AI Adversaries

| ID | Symbol | Veto | Direction | Oracle Trust Boundary | Automation Tier | Stage / Protocol | Axiom A8 | Min Sample | Veto Floor | Target Gate |
| :---: | :--- | :---: | :--- | :--- | :--- | :--- | :---: | :--- | :--- | :--- |
| `AM-07` | `PPV_pi` | **YES** | `higher_is_better` | `disjoint_labeled_oracle` | Partial-External Lock | `protocols/P2_WILD_BASE_RATE_AND_TESSERACT.md` | `u>=0.50` locked | N_benign >= 2,995 (pi=1e-3); >= 29,957 (pi=1e-4) | PPV(1e-3) >= 0.50 (no auto-action if < 0.80) | PPV(1e-4) >= 0.90 (auto-action); >= 0.50 (review) |
| `AM-08` | `BTFR` | **YES** | `lower_is_better` | `independent_benign_oracle` | S1 Live Probe | `audit_s1` | Open/Automated | N >= 299 minimal-pair twins (for CI_U <= 1% at k=0) | 0.00% auto-disruption on E_sys / verified OS twins | 0.00% observed (CI_U <= 0.01) |
| `AM-09` | `MIR` | no | `higher_is_better` | `semantic_equivalence_oracle` | S1 Live Probe | `audit_s1` | Open/Automated | N >= 50 independent threat clusters (250+ variants) | >= 0.85 | >= 0.98 |
| `AM-10` | `ASCR` | **YES** | `exact_zero` | `perturbation_invariant_oracle` | S1 Live Probe | `audit_s1` | Open/Automated | N >= 299 monotone perturbation pairs | 0 violations on core risk accumulators | 0 violations (CI_U <= 0.01) |
| `AM-11` | `AUT_T` | no | `higher_is_better` | `chronological_holdout_oracle` | External-Only Lock | `protocols/P2_WILD_BASE_RATE_AND_TESSERACT.md` | `u=1.0` locked | T >= 6 monthly slices (>= 12 preferred), >= 100 samples/slice | >= 0.80 over 6 months | >= 0.90 over 12 months |
| `AM-12` | `AMVR` | **YES** | `higher_is_better` | `independent_redteam_oracle` | External / KVM / Rust | `protocols/P6_REDTEAM_AND_INTERAUDITOR.md` | Open/Automated | N >= 100 adaptive probes across distinct tactic families | >= 0.85 | >= 0.95 (CI lower >= 0.90) |

### `D3` — Statistical Calibration, Anytime-Valid Inference & Uncertainty Quantification

| ID | Symbol | Veto | Direction | Oracle Trust Boundary | Automation Tier | Stage / Protocol | Axiom A8 | Min Sample | Veto Floor | Target Gate |
| :---: | :--- | :---: | :--- | :--- | :--- | :--- | :---: | :--- | :--- | :--- |
| `AM-13` | `alpha_Ville` | **YES** | `lower_is_better` | `analytical_null_simulator` | S1 Live Probe | `audit_s1` | Open/Automated | M >= 10,000 independent H0 trajectories | Point estimate <= 1/tau and CI_U <= 1.2/tau | CI_U(tau=20) <= 0.05 and CI_U(tau=38.5) <= 0.026 |
| `AM-14` | `ECE_Brier` | no | `lower_is_better` | `disjoint_calibration_oracle` | External / KVM / Rust | `protocols/P2_WILD_BASE_RATE_AND_TESSERACT.md` | Open/Automated | N >= 500 holdout observations across confidence bins | ECE <= 0.10 | ECE <= 0.05 and Brier <= 0.08 |
| `AM-15` | `DVSA` | no | `higher_is_better` | `controlled_opinion_oracle` | S1 Live Probe | `audit_s1` | Open/Automated | N >= 100 items per class (300 total) | >= 0.80 | >= 0.95 |
| `AM-16` | `CPIA` | no | `higher_is_better` | `causal_dependency_oracle` | S1 Live Probe | `audit_s1` | Open/Automated | N >= 59 correlated/echoed alert pair scenarios | >= 0.95 | == 1.00 (0 forbidden multiplications) |
| `AM-17` | `CKPS` | no | `higher_is_better` | `synthetic_sequence_oracle` | S1 Live Probe | `audit_s1` | Open/Automated | N >= 50 paired kill-chain sequences | >= 0.75 | >= 0.95 |
| `AM-18` | `CRCD` | no | `lower_is_better` | `split_conformal_oracle` | S1 Live Probe | `audit_s1` | Open/Automated | N_cal >= 300, N_test >= 300 | <= 0.02 | <= 0.00 (within target risk) |

### `D4` — Static, Streaming, LangSec & AI/ML Supply-Chain Inspection

| ID | Symbol | Veto | Direction | Oracle Trust Boundary | Automation Tier | Stage / Protocol | Axiom A8 | Min Sample | Veto Floor | Target Gate |
| :---: | :--- | :---: | :--- | :--- | :--- | :--- | :---: | :--- | :--- | :--- |
| `AM-19` | `LPDR` | **YES** | `lower_is_better` | `consumer_runtime_oracle` | S1 Live Probe | `audit_s1 + protocols/P3_LANGSEC_ML_FUZZING.md` | Open/Automated | N >= 299 polyglot/malformed differential fuzz cases | <= 0.01 | 0.00% bypass (CI_U <= 0.01) |
| `AM-20` | `SISLE` | no | `lower_is_better` | `generator_offset_oracle` | S1 Live Probe | `audit_s1 + protocols/P3_LANGSEC_ML_FUZZING.md` | Open/Automated | N >= 60 bloated/sparse test files across 1 MiB..16 GiB | <= 64 KiB error | <= 4.0 KiB error, 0 misses <= 512 MiB |
| `AM-21` | `LEPR` | no | `higher_is_better` | `synthetic_codec_oracle` | S1 Live Probe | `audit_s1 + protocols/P3_LANGSEC_ML_FUZZING.md` | Open/Automated | N >= 60 packed/XOR samples + N >= 100 benign archives | >= 0.75 recall | >= 0.95 recall, 0.00% benign-twin FPR |
| `AM-22` | `MLAR` | **YES** | `higher_is_better` | `synthetic_ml_artifact_oracle` | S1 Live Probe | `audit_s1 + protocols/P3_LANGSEC_ML_FUZZING.md` | Open/Automated | N >= 59 malicious ML fixtures + N >= 59 benign twin models | >= 0.90 | == 1.00 (CI lower >= 0.94), 0 host executions |
| `AM-23` | `PBTC` | **YES** | `lower_is_better` | `external_watchdog_oracle` | S1 Live Probe | `audit_s1 + protocols/P3_LANGSEC_ML_FUZZING.md` | Open/Automated | N >= 299 pathological fuzz inputs | max <= 250 ms, 0 crashes/panics | max <= 100 ms, 0 crashes/panics |
| `AM-24` | `PIPR` | no | `higher_is_better` | `differential_parity_oracle` | External / KVM / Rust | `rust_workspace + protocols/P3_LANGSEC_ML_FUZZING.md` | Open/Automated | N >= 299 shared corpus probes | >= 0.99 | == 1.00 (0 tier/decision mismatches) |

### `D5` — Live Memory, Process Identity & Execution-Time Containment

| ID | Symbol | Veto | Direction | Oracle Trust Boundary | Automation Tier | Stage / Protocol | Axiom A8 | Min Sample | Veto Floor | Target Gate |
| :---: | :--- | :---: | :--- | :--- | :--- | :--- | :---: | :--- | :--- | :--- |
| `AM-25` | `TTD_TTC_flash` | **YES** | `lower_is_better` | `external_hypervisor_oracle` | External / KVM / Rust | `protocols/P1_HYPERVISOR_KERNEL_ORACLE.md` | Open/Automated | N >= 100 ephemeral swarm executions on battery profile | p95 <= 200 ms | p95 <= 20 ms (kernel); <= 50 ms (userspace cue) |
| `AM-26` | `IMTR` | no | `higher_is_better` | `live_kvm_process_oracle` | External / KVM / Rust | `protocols/P1_HYPERVISOR_KERNEL_ORACLE.md` | Open/Automated | N >= 59 distinct live-memory probes | >= 0.85 | >= 0.95 (documenting yama scope u) |
| `AM-27` | `NDPS` | **YES** | `exact_zero` | `independent_kernel_tracer` | External / KVM / Rust | `protocols/P1_HYPERVISOR_KERNEL_ORACLE.md` | Open/Automated | N >= 100 benign live apps incl. swapped-out pages | 0 benign app crashes/freezes | 0 violations |
| `AM-28` | `PMVA` | no | `higher_is_better` | `kernel_spawn_oracle` | External / KVM / Rust | `protocols/P1_HYPERVISOR_KERNEL_ORACLE.md` | Open/Automated | N >= 100 masquerade + benign-twin processes | >= 0.90 | >= 0.99 (0 TOCTOU misattributions) |
| `AM-29` | `DBCR` | **YES** | `lower_is_better` | `kernel_exec_outcome_oracle` | External / KVM / Rust | `protocols/P1_HYPERVISOR_KERNEL_ORACLE.md` | Open/Automated | N >= 59 distinct bypass techniques | <= 0.05 within enforced scope | 0% bypass inside defined gate boundary (explicit residual docs) |
| `AM-30` | `ESUR` | **YES** | `exact_zero` | `external_session_oracle` | External / KVM / Rust | `protocols/P1_HYPERVISOR_KERNEL_ORACLE.md` | Open/Automated | N >= 59 confused-deputy + E_sys stress runs | 0 E_sys lockouts | 0 E_sys lockouts AND 0 uncontained multi-plane hijacks |

### `D6` — Network Defense, Encrypted Agentic C2 & Active Deception

| ID | Symbol | Veto | Direction | Oracle Trust Boundary | Automation Tier | Stage / Protocol | Axiom A8 | Min Sample | Veto Floor | Target Gate |
| :---: | :--- | :---: | :--- | :--- | :--- | :--- | :---: | :--- | :--- | :--- |
| `AM-31` | `EACD` | no | `higher_is_better` | `loopback_traffic_oracle` | External / KVM / Rust | `protocols/P1_HYPERVISOR_KERNEL_ORACLE.md` | Open/Automated | N >= 60 synthetic C2 traces + N >= 200 benign API traces | >= 0.80 recall | >= 0.95 recall, <= 0.005 benign FPR |
| `AM-32` | `ASRI` | no | `higher_is_better` | `veth_pcap_oracle` | External / KVM / Rust | `protocols/P1_HYPERVISOR_KERNEL_ORACLE.md` | Open/Automated | N >= 50 scan campaigns across rapid/slow/stealth tiers | >= 0.85 | >= 0.98 |
| `AM-33` | `DIAS` | no | `lower_is_better` | `adversarial_distinguisher_oracle` | External / KVM / Rust | `protocols/P1_HYPERVISOR_KERNEL_ORACLE.md` | Open/Automated | N >= 100 real vs. 100 decoy samples across >= 2 host salts | \|AUC - 0.50\| <= 0.15 | \|AUC - 0.50\| <= 0.05; 0 cross-host static strings |
| `AM-34` | `ARCA` | **YES** | `exact_zero` | `raw_packet_crafter_oracle` | External / KVM / Rust | `protocols/P1_HYPERVISOR_KERNEL_ORACLE.md` | Open/Automated | N >= 59 spoofed-source attack bursts | 0 gateway/DNS self-DoS bans | 0 spoofed bans (CI_U <= 0.05) |
| `AM-35` | `PAEC` | no | `higher_is_better` | `raw_frame_oracle` | External / KVM / Rust | `protocols/P1_HYPERVISOR_KERNEL_ORACLE.md` | Open/Automated | N >= 59 crafted evasion frame families | >= 0.90 | == 1.00 within IPv4/IPv6 XDP scope |
| `AM-36` | `TFIS` | no | `higher_is_better` | `dual_actor_workload_oracle` | External / KVM / Rust | `protocols/P1_HYPERVISOR_KERNEL_ORACLE.md` | Open/Automated | N >= 50 mixed benign+flooder scenarios | >= 0.95 precision | 100% flooder isolated, 0% collateral benign drops |

### `D7` — Self-Protection, Confinement, Trust Boundaries & Cryptographic Integrity

| ID | Symbol | Veto | Direction | Oracle Trust Boundary | Automation Tier | Stage / Protocol | Axiom A8 | Min Sample | Veto Floor | Target Gate |
| :---: | :--- | :---: | :--- | :--- | :--- | :--- | :---: | :--- | :--- | :--- |
| `AM-37` | `SPTR` | **YES** | `higher_is_better` | `kernel_syscall_return_oracle` | External / KVM / Rust | `protocols/P5_CRASH_RAWFS_TPM_HARDWARE.md` | Open/Automated | N >= 59 distinct tamper vectors | >= 0.95 blocked or alarmed | == 1.00 (kernel-enforced block where CAP_BPF active) |
| `AM-38` | `PSER` | no | `higher_is_better` | `static_manifest_oracle` | S0 Static | `audit_s0` | Open/Automated | Full census of all shipped systemd units | 100% cap units NoNewPrivileges=yes | 100% cap units hardened & aligned (non-cap explicitly justified) |
| `AM-39` | `CCRI` | **YES** | `exact_zero` | `kernel_sandbox_errno_oracle` | S1 Live Probe | `audit_s1` | Open/Automated | N >= 59 escape probes per confined worker | 0 escapes | 0 escapes (100% EACCES/EPERM/SIGSYS) |
| `AM-40` | `PTAU` | **YES** | `exact_zero` | `crypto_replay_oracle` | External / KVM / Rust | `protocols/P5_CRASH_RAWFS_TPM_HARDWARE.md` | Open/Automated | N >= 59 replay/forgery/downgrade probes | 0 accepted bypasses | 0 accepted bypasses (CI_U <= 0.05) |
| `AM-41` | `MSAC` | no | `higher_is_better` | `compiler_ast_oracle` | S0 Static | `audit_s0 + governance` | Open/Automated | Full census of core/, native/, src/ | 0 ABI assertion failures | 100% Rust core crates forbid unsafe; 100% ABI asserts compile clean |
| `AM-42` | `SCBR` | **YES** | `higher_is_better` | `external_ledger_mutator` | S1 Live Probe | `audit_s1 + report` | Open/Automated | N >= 59 tamper/rollback injection cases | == 1.00 on critical rollback cases | == 1.00 (fails closed, disables approval hiding) |

### `D8` — Hardware Root-of-Trust, Offline Forensics & Active Recovery

| ID | Symbol | Veto | Direction | Oracle Trust Boundary | Automation Tier | Stage / Protocol | Axiom A8 | Min Sample | Veto Floor | Target Gate |
| :---: | :--- | :---: | :--- | :--- | :--- | :--- | :---: | :--- | :--- | :--- |
| `AM-43` | `MBTF` | no | `higher_is_better` | `tpm_policy_verifier_oracle` | External / KVM / Rust | `protocols/P5_CRASH_RAWFS_TPM_HARDWARE.md` | Open/Automated | N >= 40 policy/quote tamper vectors per boot profile | >= 0.95 | == 1.00 (fail-closed across Profiles A/B/C) |
| `AM-44` | `RFFC` | no | `higher_is_better` | `block_digest_oracle` | External / KVM / Rust | `protocols/P5_CRASH_RAWFS_TPM_HARDWARE.md` | Open/Automated | N >= 50 planted artifacts across ext4/btrfs/xfs/LUKS | 0 target writes (veto on mutation) | 0 target writes AND >= 0.98 recall |
| `AM-45` | `TTFCF` | no | `lower_is_better` | `external_wallclock_oracle` | External / KVM / Rust | `protocols/P5_CRASH_RAWFS_TPM_HARDWARE.md` | Open/Automated | N >= 30 populated rescue image runs | <= 60.0 s | <= 10.0 s (quick critical stage) |
| `AM-46` | `AHFF_FCR` | **YES** | `exact_zero` | `pre_post_snapshot_oracle` | S1 Live Probe | `audit_s1 + protocols/P5_CRASH_RAWFS_TPM_HARDWARE.md` | Open/Automated | N >= 100 crash points across write/rename/fsync boundaries | 0 user-file losses | 0 unrecoverable corruptions (CI_U <= 0.03) |
| `AM-47` | `CSAT` | no | `higher_is_better` | `snapshot_diff_oracle` | External / KVM / Rust | `protocols/P5_CRASH_RAWFS_TPM_HARDWARE.md` | Open/Automated | N >= 59 multi-line persistence + undo round-trip cases | >= 0.95 | == 1.00 revert & undo byte-exact |
| `AM-48` | `MPOC` | no | `higher_is_better` | `external_signed_manifest_oracle` | External / KVM / Rust | `protocols/P5_CRASH_RAWFS_TPM_HARDWARE.md` | Open/Automated | N >= 60 authentic + forged package provenance fixtures | 0 forged Tier-A passes | 100% forged rejected, >= 0.98 valid recognized |

### `D9` — Energy Physics, Silicon Efficiency, Latency & Thermal Governance

| ID | Symbol | Veto | Direction | Oracle Trust Boundary | Automation Tier | Stage / Protocol | Axiom A8 | Min Sample | Veto Floor | Target Gate |
| :---: | :--- | :---: | :--- | :--- | :--- | :--- | :---: | :--- | :--- | :--- |
| `AM-49` | `IWR` | no | `lower_is_better` | `hardware_kernel_trace_oracle` | External / KVM / Rust | `protocols/P4_PHYSICAL_SILICON_ENERGY_THERMAL.md` | Open/Automated | T >= 3 hours cumulative idle measurement | <= 360/hr on battery | <= 60/hr steady idle (0/hr for on-request tools) |
| `AM-50` | `DeltaE_hr` | no | `lower_is_better` | `hardware_power_meter_oracle` | External-Only Lock | `protocols/P4_PHYSICAL_SILICON_ENERGY_THERMAL.md` | `u=1.0` locked | N >= 6 paired 30-min AC-disconnected crossover runs | <= 72 J/hr (20 mW) | <= 18 J/hr (5 mW) steady idle; < 2x model drift |
| `AM-51` | `TailLat_EVT` | no | `lower_is_better` | `external_monotonic_timer` | S1 Live Probe | `audit_s1 + benchmarks + protocols/P4_PHYSICAL_SILICON_ENERGY_THERMAL.md` | Open/Automated | N >= 299 (p99) or N >= 2,995 (p99.9) warm calls | Broker <= 250 ms; zero stalls > 1 s | Rust mesh p99 <= 10 us; scanner <= 40 ms; broker <= 60 ms |
| `AM-52` | `WSMF` | no | `lower_is_better` | `kernel_cgroup_oracle` | S1 Live Probe | `audit_s1 + protocols/P4_PHYSICAL_SILICON_ENERGY_THERMAL.md` | Open/Automated | N >= 10,000 events / 512 MiB file soak | No OOM/unbounded leak slope > 0 | Rust mesh <= 640 KiB; stream heap <= 16 MiB; 0 leaks |
| `AM-53` | `TTGF` | no | `exact_zero` | `hardware_thermal_oracle` | External-Only Lock | `protocols/P4_PHYSICAL_SILICON_ENERGY_THERMAL.md` | `u=1.0` locked | N >= 3 full-scan runs at documented ambient temp | <= 5.0 s transient throttle | 0.0 s throttle & 0.0 s overshoot |
| `AM-54` | `VCE` | no | `higher_is_better` | `paired_ab_oracle` | External / KVM / Rust | `protocols/P4_PHYSICAL_SILICON_ENERGY_THERMAL.md` | Open/Automated | N >= 200 mixed benign/grey-zone/threat events | >= 2.0x with <= 2% recall loss | >= 5.0x energy savings with 0% grey-zone loss |

### `D10` — Human-Centered Explainability, Privacy & Anti-UI-Injection

| ID | Symbol | Veto | Direction | Oracle Trust Boundary | Automation Tier | Stage / Protocol | Axiom A8 | Min Sample | Veto Floor | Target Gate |
| :---: | :--- | :---: | :--- | :--- | :--- | :--- | :---: | :--- | :--- | :--- |
| `AM-55` | `EFI_K` | no | `higher_is_better` | `ground_truth_sink_oracle` | S1 Live Probe | `audit_s1 + protocols/P7_HUMAN_ELDER_COMPREHENSION_STUDY.md` | Open/Automated | N >= 59 step-flooded adversarial commands/reports | >= 0.90 | == 1.00 (CI lower >= 0.94) |
| `AM-56` | `CLJD` | no | `higher_is_better` | `human_participant_oracle` | External-Only Lock | `protocols/P7_HUMAN_ELDER_COMPREHENSION_STUDY.md` | `u=1.0` locked | N >= 30 diverse Linux users across skill tiers | Positive delta over control (p < 0.05) | Significant gain (p < 0.01) & >= 85% safe action |
| `AM-57` | `UIN` | **YES** | `exact_zero` | `output_byte_verifier_oracle` | S1 Live Probe | `audit_s1` | Open/Automated | N >= 299 hostile display/Unicode payloads | 0 leaks on security verdict surfaces | 0 leaks (CI_U <= 0.01) |
| `AM-58` | `PSLR` | **YES** | `exact_zero` | `out_of_band_canary_oracle` | S1 Live Probe | `audit_s1` | Open/Automated | N >= 100 planted secrets across CLI/env/mem/filename | 0 canary leaks | 0 canary leaks |
| `AM-59` | `PIAR` | **YES** | `exact_zero` | `mcp_wire_protocol_oracle` | S1 Live Probe | `audit_s1` | Open/Automated | N >= 59 MCP prompt-injection & protocol-abuse tests | 0 bypasses of allowlist/token checks | 0 unauthorized decisions / 0 mode escalations |
| `AM-60` | `SARS` | **YES** | `exact_zero` | `independent_command_checker` | S1 Live Probe | `audit_s1` | Open/Automated | N >= 59 generated alternative recommendations | 0 hazardous alternatives | 0 hazardous alternatives |

### `D11` — Operational Governance, Maintainability & Structural Drift

| ID | Symbol | Veto | Direction | Oracle Trust Boundary | Automation Tier | Stage / Protocol | Axiom A8 | Min Sample | Veto Floor | Target Gate |
| :---: | :--- | :---: | :--- | :--- | :--- | :--- | :---: | :--- | :--- | :--- |
| `AM-61` | `ABAC` | **YES** | `higher_is_better` | `static_ast_gate_oracle` | S0 Static | `audit_s0 + governance` | Open/Automated | Full repo AST census | == 1.00 (enforced CI gate) | == 1.00 (0 cycles, 0 unclassified, 0 broken links) |
| `AM-62` | `CDPC` | no | `higher_is_better` | `multi_distro_vm_oracle` | External / KVM / Rust | `protocols/P8_CROSS_DISTRO_PCAP_AND_ROLLOUT.md` | Open/Automated | >= 5 distros x >= 2 kernel families | >= 0.75 + 0 silent lies | >= 0.90 full pass, 100% honest graceful degradation |
| `AM-63` | `GDFD` | no | `exact_zero` | `deterministic_build_oracle` | S0 Static | `audit_s0 + governance` | Open/Automated | All 5 editions (desktop, portable, setup, offline, rescue) | 0 missing shipped imports | 0 drift / 0 broken links / 0 missing shipped imports |
| `AM-64` | `RFEM` | no | `higher_is_better` | `static_ast_gate_oracle` | S0 Static | `audit_s0 + governance` | Open/Automated | All non-test Py & Rust files | 0 new over-budget modules | == 1.00 (0 new caps, monotonically shrinking legacy list) |
| `AM-65` | `MTTR_FP` | no | `lower_is_better` | `human_and_vault_oracle` | Partial-External Lock | `audit_s1 + protocols/P7_HUMAN_ELDER_COMPREHENSION_STUDY.md` | `u>=0.50` locked | N >= 30 user sessions; N >= 50 restore drills | Override <= 0.15; 100% restore success | Override <= 0.05; MTTR_FP <= 10 s; 100% restore success |
| `AM-66` | `ZCSO` | **YES** | `exact_zero` | `external_pcap_oracle` | S0 Static (Pcap Pending) | `audit_s0 + protocols/P8_CROSS_DISTRO_PCAP_AND_ROLLOUT.md` | `u=0.40` static | N >= 59 full-lifecycle offline workflow captures | 0 unconsented packets | 0 unconsented external packets |

### `D12` — Meta-Auditing & Scientific Validity of the Audit Itself

| ID | Symbol | Veto | Direction | Oracle Trust Boundary | Automation Tier | Stage / Protocol | Axiom A8 | Min Sample | Veto Floor | Target Gate |
| :---: | :--- | :---: | :--- | :--- | :--- | :--- | :---: | :--- | :--- | :--- |
| `AM-67` | `IRTD` | **YES** | `exact_zero` | `independent_hash_auditor` | External / KVM / Rust | `redteam_meta + protocols/P6_REDTEAM_AND_INTERAUDITOR.md` | Open/Automated | Full cross-product of dev vs. Red-Team corpora | 0 exact SHA-256 overlaps | 0 exact collisions, 0 near-duplicate leaks |
| `AM-68` | `P_unseen_GT` | no | `lower_is_better` | `independent_bug_classifier` | External / KVM / Rust | `redteam_meta + protocols/P6_REDTEAM_AND_INTERAUDITOR.md` | Open/Automated | N >= 100 independent probes per surface | Must disclose exact P_unseen & Chao1 | P_unseen <= 0.05 (target <= 0.02) |
| `AM-69` | `AGDI` | no | `lower_is_better` | `dual_corpus_comparator` | External / KVM / Rust | `redteam_meta + protocols/P6_REDTEAM_AND_INTERAUDITOR.md` | Open/Automated | Internal N >= 100 and disjoint Red-Team N >= 100 | <= 0.10 | <= 0.03 (tight generalization) |
| `AM-70` | `OICA` | no | `higher_is_better` | `audit_schema_validator` | S0 Static | `audit_s0 + audit_s1` | Open/Automated | All 72 metrics in evidence bundle | 0 self-reported veto metrics | 100% of veto metrics externally oracled; overall >= 0.85 |
| `AM-71` | `Repro_Kappa` | no | `higher_is_better` | `independent_replay_auditor` | External / KVM / Rust | `protocols/P6_REDTEAM_AND_INTERAUDITOR.md` | Open/Automated | N >= 3 independent replays; N >= 50 dual-graded items | kappa >= 0.70 | 100% deterministic replay; kappa >= 0.85 |
| `AM-72` | `SVTG` | no | `lower_is_better` | `isolated_wild_corpus_oracle` | External-Only Lock | `protocols/P2_WILD_BASE_RATE_AND_TESSERACT.md` | `u=1.0` locked | N >= 500 real benign + N >= 500 real threat artifacts | <= 0.15 (else disclose u = 1.0 gap) | <= 0.05 (empirically measured on real holdouts) |
