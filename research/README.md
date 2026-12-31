# HearthAV Security Research Hub

Welcome to HearthAV's unified research repository. Every scientific investigation, adversarial benchmark corpus, independent Red-Team wargame, live GTK 3 experiment dashboard, and dated research paper lives here—strictly decoupled from production code in [`HearthAV/`](../HearthAV/).

---

## Start Here — Quick Navigation

| What are you looking for? | Go Here |
| :--- | :--- |
| **How to do the science, use every tool, & run future research** | [`SCIENTIFIC_METHODOLOGY_AND_TOOLKIT_GUIDE.md`](SCIENTIFIC_METHODOLOGY_AND_TOOLKIT_GUIDE.md) |
| **Historical comparisons for both programmes** | [Pinned S0 and S1 audits, RV-A-05 and the decision workflow](hearthproof_v1/history/README.md) |
| **HearthProof v1** · C0 and C1 | [H1 verifier](hearthproof_v1/README.md) · [H2 bounded policy](hearthproof_v1/h2/README.md) · [H5a replication](hearthproof_v1/replication/README.md) · [Repository validation](hearthproof_v1/C1_VALIDATION.md) |
| **Unified Threat Detection v1** · C0 and C1 | [Eight-plane baseline](unified_threat_detection_v1/README.md) · [H8 and H9](unified_threat_detection_v1/c1/README.md) · [Reserve custody](unified_threat_detection_v1/fixtures/sealed/README.md) · [Joint C1 paper](papers/2026-12-30_HEARTHPROOF_H2_AND_UNIFIED_H8_H9.md) |
| **Latest HearthAudit v1 (Session 18) — Epistemic 72-Metric Auditing, RFC 6962 Merkle `SAV-Audit` Ledger, Structural MinHash (`H4` `1/14` falsified → `H4b` `14/14`, `0/34` twins FP), 50k+ Ville Trials (`CP95_U <= 0.0052`), CIRS `22.76×` Speedup (`12/12` recall), `31/72` (`43.06%`) Live Coverage (`u=0.606`), Caught & Fixed Real `AM-23` $O(n^2)$ DoS + `AM-57` ZW Bypass (`+0` TCB LOC), 3-Round Red-Team `188/188` (`100%`)** | [`auditing-methods/`](auditing-methods/) ([`FINAL_REPORT.md`](auditing-methods/FINAL_REPORT.md), [`CORE_METRICS_CATALOG.md`](auditing-methods/CORE_METRICS_CATALOG.md), [`HEARTHAV_LIVE_AUDIT_MAPPING.md`](auditing-methods/HEARTHAV_LIVE_AUDIT_MAPPING.md), [`Systemwide Efficacy Kit`](../benchmarks/systemwide-efficacy/README.md)) |
| **Formal dated research papers (human-first monographs)** | [`papers/`](papers/) |
| **Latest HearthScale v1 (Session 17) — Complexity Governance, 12-Unit 4-Stratum DAG (`PC_sub 91.0→37.5%`, `max_SCC 9→1`, `DL_DRH 6.22×`), Polyglot Fitness Engine & SHA-256 Cache (`CogC>50 FNR 98.24→0%`, `26.5×` KVM speedup), Decentralized Manifests (`11→1` site, 100% 5-ed. parity), Single-Source ABI Contracts (`32/32` active core, caught `A3-DIV-001`), TCB/BPF Freeze, `hearthscale.py` (`36.0×` context packs, `100%` CIRS HR recall) & 3-Round Law 4/5/5b `UNCONDITIONAL ACCEPT` (`218` unique items, `0/33` FP)** | [`hearthscale_v1/`](hearthscale_v1/) ([`FINAL_REPORT.md`](hearthscale_v1/FINAL_REPORT.md), [`DEFENSE_METRICS_SPEC.md`](hearthscale_v1/DEFENSE_METRICS_SPEC.md), [`LITERATURE_REVIEW.md`](hearthscale_v1/LITERATURE_REVIEW.md)) |
| **LunaTUI v1 (Session 15) — Dynamic Windowed Luna XP Terminal Installer (`DA1`-sentinel probing under `env -i`, `T4→T0` five-tier rendering, LUT Bliss meadow `0.78 ms`, `SrcOver` shadows, Bayer `4×4`, `19.31×` diff + `DEC ?2026h..l`, `5.4 ms` live `SIGWINCH` reflow, `?1002h` `0`-hover-wake mouse, `SO_PEERCRED` `installer_tui_session.py`, `RC-01..12` + `RC2-01..06` closed)** | [`luna_tui_installer_v1/`](luna_tui_installer_v1/) ([`FINAL_REPORT.md`](luna_tui_installer_v1/FINAL_REPORT.md), [`DEFENSE_METRICS_SPEC.md`](luna_tui_installer_v1/DEFENSE_METRICS_SPEC.md), [`LITERATURE_REVIEW.md`](luna_tui_installer_v1/LITERATURE_REVIEW.md)) |
| **HearthMesh v2 (Session 14) — Battery-Optimal Cross-Subsystem Orchestration Against Autonomous AI APTs, Confused-Deputy Agents & Novel Malware (`CTEG-2` `SessionCluster`, `OP-eFuse v2`, `EVSI-Cue v2`, Confused-Deputy Envelope, `BPF_RB_NO_WAKEUP` + `<1 ms` Push-Wake, HMAC-SHA256 `CLOCK_BOOTTIME` Checkpoints, `hearth_mesh_bridge.py`, `hearthd/mesh_orch.rs`)** | [`hearthmesh_v2/`](hearthmesh_v2/) ([`FINAL_REPORT.md`](hearthmesh_v2/FINAL_REPORT.md), [`DEFENSE_METRICS_SPEC.md`](hearthmesh_v2/DEFENSE_METRICS_SPEC.md), [`LITERATURE_REVIEW.md`](hearthmesh_v2/LITERATURE_REVIEW.md)) |
| **HearthProbe Deep v1 (Session 13) — Size-Invariant Streaming (`SEEK_DATA`/`SEEK_HOLE`, PELT, Haar, `e-detector`), Dual-Gated Blind XOR, PickleBall Abstract VM, Cross-Engine Fusion, Subjective Logic `(b,d,u,a)` & `HearthMesh` `CueKind::DeepProbe` VoI (`hearthprobe_deep*`, `hearth-probe::deep`, `hearthav deep-probe`)** | [`hearthprobe_deep_v1/`](hearthprobe_deep_v1/) ([`FINAL_REPORT.md`](hearthprobe_deep_v1/FINAL_REPORT.md), [`DEFENSE_METRICS_SPEC.md`](hearthprobe_deep_v1/DEFENSE_METRICS_SPEC.md), [`LITERATURE_REVIEW.md`](hearthprobe_deep_v1/LITERATURE_REVIEW.md)) |
| **HearthRescue v2 (Session 12) — Forensic-First, Live-Instantiated Cross-View (`V_live↔V_off`), Tri-Domain Thermal/Battery (`H10b`) & ClamAV-Last Offline Rescue (`rescue_power_therm`, `rescue_provenance`, `rescue_pipeline`, multi-FS `ext4`/`btrfs`/`xfs`)** | [`offline_rescue_v2/`](offline_rescue_v2/) ([`FINAL_REPORT.md`](offline_rescue_v2/FINAL_REPORT.md), [`DEFENSE_METRICS_SPEC.md`](offline_rescue_v2/DEFENSE_METRICS_SPEC.md), [`LITERATURE_REVIEW.md`](offline_rescue_v2/LITERATURE_REVIEW.md)) |
| **HearthProc v1 (Session 11) — On-Request, Battery-Optimal (`0.0 J/hr` idle), Identity-Verified Plain-English Process Inspector (`proc_inspect*`, `desktop_processes`, 5-tier cached oracle, `io_uring`/AI-APT fusion, `prctl` AST)** | [`process_inspector_v1/`](process_inspector_v1/) ([`FINAL_REPORT.md`](process_inspector_v1/FINAL_REPORT.md), [`DEFENSE_METRICS_SPEC.md`](process_inspector_v1/DEFENSE_METRICS_SPEC.md), [`LITERATURE_REVIEW.md`](process_inspector_v1/LITERATURE_REVIEW.md)) |
| **Silent Silicon v1 (Session 10) — Phase 2 Silent Silicon & Surgical Isolation (`2A–2D`): HW TPM 2.0 SRK/CFB128, External OpenPGP `V_pkg` & Btrfs/XFS/LUKS RawFS, `dev`/`agent` Zones & `BenignRole`/`STARTUP`, FIDO2/Polkit Physical-Touch Gates, and Encrypted Agentic C2 → HearthMesh** | [`silent_silicon_v1/`](silent_silicon_v1/) ([`FINAL_REPORT.md`](silent_silicon_v1/FINAL_REPORT.md), [`DEFENSE_METRICS_SPEC.md`](silent_silicon_v1/DEFENSE_METRICS_SPEC.md), [`LITERATURE_REVIEW.md`](silent_silicon_v1/LITERATURE_REVIEW.md)) |
| **Quiet Shield v1 (Session 9) — Phase 1 Zero-Friction APT Closure (`1A–1E`): Anti-Fingerprinting Deception, Sandboxed Immune IPC, Bidirectional Wall–Mesh Cues, Anti-Flood Attribution & Battery-Optimal Kernel Hardening** | [`quiet_shield_v1/`](quiet_shield_v1/) ([`FINAL_REPORT.md`](quiet_shield_v1/FINAL_REPORT.md), [`DEFENSE_METRICS_SPEC.md`](quiet_shield_v1/DEFENSE_METRICS_SPEC.md), [`LITERATURE_REVIEW.md`](quiet_shield_v1/LITERATURE_REVIEW.md)) |
| **HearthSetup v1 (Session 8) — Progressive Self-Protecting (`P0–P5`), Crash-Safe, Cross-Distro, Terminal-Resilient & Battery-Optimal Installer/Lifecycle** | [`hearthsetup_v1/`](hearthsetup_v1/) ([`FINAL_REPORT.md`](hearthsetup_v1/FINAL_REPORT.md), [`DEFENSE_METRICS_SPEC.md`](hearthsetup_v1/DEFENSE_METRICS_SPEC.md), [`LITERATURE_REVIEW.md`](hearthsetup_v1/LITERATURE_REVIEW.md)) |
| **Desktop appearance and sound (Session 8)** | [Results](personalization/FINAL_REPORT.md) · [Evidence](personalization/LITERATURE_REVIEW.md) · [Proposed participant study](personalization/STUDY_PROTOCOL.md) · [Try it](../HearthAV/docs/guides/APPEARANCE.md) |
| **HearthMesh v1 (Session 7) — Cross-Subsystem Causal Cohesion, OP-eFuse & VoI Battery-Optimal APT Defense** | [`hearthmesh_v1/`](hearthmesh_v1/) ([`FINAL_REPORT.md`](hearthmesh_v1/FINAL_REPORT.md), [`DEFENSE_METRICS_SPEC.md`](hearthmesh_v1/DEFENSE_METRICS_SPEC.md), [`LITERATURE_REVIEW.md`](hearthmesh_v1/LITERATURE_REVIEW.md)) |
| **HearthWall v2 (Session 6) — Adaptive, Stateful, Battery-Optimized & Deceptive Firewall** | [`hearthwall_v2/`](hearthwall_v2/) ([`FINAL_REPORT.md`](hearthwall_v2/FINAL_REPORT.md), [`DEFENSE_METRICS_SPEC.md`](hearthwall_v2/DEFENSE_METRICS_SPEC.md), [`LITERATURE_REVIEW.md`](hearthwall_v2/LITERATURE_REVIEW.md)) |
| **HearthMem v1 (Session 5) — Battery-Optimized Live Process Memory Inspection** | [`memory_inspector_v1/`](memory_inspector_v1/) ([`FINAL_REPORT.md`](memory_inspector_v1/FINAL_REPORT.md), [`DEFENSE_METRICS_SPEC.md`](memory_inspector_v1/DEFENSE_METRICS_SPEC.md), [`LITERATURE_REVIEW.md`](memory_inspector_v1/LITERATURE_REVIEW.md)) |
| **HearthImmune ML v2 (Session 4) — Battery-Efficient Liquid ML & Active Healing** | [`immune_ml_v2/`](immune_ml_v2/) ([`FINAL_REPORT.md`](immune_ml_v2/FINAL_REPORT.md), [`DEFENSE_METRICS_SPEC.md`](immune_ml_v2/DEFENSE_METRICS_SPEC.md), [`LITERATURE_REVIEW.md`](immune_ml_v2/LITERATURE_REVIEW.md)) |
| **Custom Scanner v5 (Session 3) — Detection, Context & Parity (Excl. ClamAV)** | [`scanner_v5/`](scanner_v5/) ([`FINAL_REPORT_V5.md`](scanner_v5/FINAL_REPORT_V5.md), [`DEFENSE_METRICS_SPEC.md`](scanner_v5/DEFENSE_METRICS_SPEC.md)) |
| **HearthShell v4 (Session 2) — Moved-Goalpost Defense** | [`hearthshell_v4/`](hearthshell_v4/) ([`FINAL_REPORT_V4.md`](hearthshell_v4/FINAL_REPORT_V4.md), [`DEFENSE_METRICS_SPEC.md`](hearthshell_v4/DEFENSE_METRICS_SPEC.md)) |
| **HearthShell v3 (Session 1) — Gate, Atlas, Polyglot & TLS/PKI** | [`hearthshell_v3/`](hearthshell_v3/) ([`FINAL_REPORT.md`](hearthshell_v3/FINAL_REPORT.md), [`LAB_NOTEBOOK.md`](hearthshell_v3/LAB_NOTEBOOK.md)) |
| **Reusable air-gapped KVM VM testing lab & 18-scenario PKI harness** | [`../HearthAV/tests/vm/hearthshell_vm_lab/README.md`](../HearthAV/tests/vm/hearthshell_vm_lab/README.md) |
| **Prior graduated R&D archive (HearthProbe, HearthWall, HearthImmune, HearthBoot, HearthShell v1/v2)** | [`old/README.md`](old/README.md) |

---

## Directory Map

```text
research/
├── README.md                                        # You are here — master research index
├── SCIENTIFIC_METHODOLOGY_AND_TOOLKIT_GUIDE.md      # Complete methodology & tool handbook for future sessions
│
├── papers/                                          # Formal dated technical monographs
│   ├── 2026-12-29_HEARTHAV_REFINEMENT_AUDIT_V1_PAPER.md
│   ├── 2026-12-28_HEARTHAUDIT_V1_EPISTEMIC_AUDITING_PAPER.md
│   ├── 2026-12-27_HEARTHSCALE_V1_COMPLEXITY_GOVERNANCE_PAPER.md
│   ├── 2026-12-27_HEARTHAV_LUNATUI_V1_DYNAMIC_WINDOWED_INSTALLER_PAPER.md
│   ├── 2026-12-27_HEARTHMESH_V2_AUTONOMOUS_AI_APT_BATTERY_ORCHESTRATION_PAPER.md
│   ├── 2026-12-27_HEARTHPROBE_DEEP_V1_RESEARCH_PAPER.md
│   ├── 2026-12-27_HEARTHRESCUE_V2_OFFLINE_FORENSICS_BATTERY_PAPER.md
│   ├── 2026-12-27_HEARTHPROC_V1_PROCESS_INSPECTOR_RESEARCH_PAPER.md
│   ├── 2026-12-27_HEARTHAV_SILENT_SILICON_PHASE2_RESEARCH_PAPER.md
│   ├── 2026-12-27_HEARTHAV_QUIET_SHIELD_PHASE1_RESEARCH_PAPER.md
│   ├── 2026-12-26_HEARTHSETUP_V1_FORTRESS_INSTALLER_PAPER.md
│   ├── 2026-12-26_HEARTHAV_DESKTOP_PERSONALIZATION.md
│   ├── 2026-12-26_HEARTHMESH_V1_COHESIVE_APT_DEFENSE_PAPER.md
│   ├── 2026-12-26_HEARTHWALL_V2_ADAPTIVE_DECEPTIVE_FIREWALL_PAPER.md
│   ├── 2026-12-25_HEARTHAV_CUSTOM_SCANNER_V5_RESEARCH_PAPER.md
│   ├── 2026-12-25_HEARTHAV_MEMORY_INSPECTOR_V1_RESEARCH_PAPER.md
│   ├── 2026-12-25_HEARTHIMMUNE_ML_V2_LIQUID_BATTERY_PAPER.md
│   ├── 2026-12-25_HEARTHSHELL_V3_BASH_INSPECTOR_RESEARCH_PAPER.md
│   └── 2026-12-25_HEARTHSHELL_V4_MOVED_GOALPOST_DEFENSE_PAPER.md
│
├── refinement_audit_v1/                             # Refinement Audit v1: Static FP/Parity/Latency, Deep v1 & Immune ML v2 (H1–H17, ADR-0005)
│   ├── FINAL_REPORT.md                              #   Executive outcomes, R1–R4 trajectory, held-out test metrology, gates & runtime-stress-v2 spec
│   ├── SCIENTIFIC_REPORT.md                         #   IMRaD paper with three-tier overfixing/overfitting assessment
│   ├── LAB_NOTEBOOK.md                              #   Chronological lab notebook (COMPLETE)
│   ├── scripts/                                     #   KVM reprobe harness, ambient test evaluator, diagnostics & 34/34 Law 4/5 probes
│   └── state/                                       #   Captured train+val (R1–R4, Kali), one-shot held-out test & red-team JSON ledgers
│
├── auditing-methods/                                # Session 18: HearthAudit v1 Epistemic 72-Metric Auditing, SAV-Audit Ledger & Live Probes (H1–H12, C0→C_FINAL_KVM)
│   ├── LITERATURE_REVIEW.md                         #   67-citation survey (Axelsson, Pendlebury TESSERACT, Vovk-Wang, Ramdas, RFC 6962, Böhme-Falk, Pillai, Maurer-Pontil)
│   ├── CORE_METRICS_CATALOG.md                      #   Canonical 72-metric (D1–D12) definitions, trust boundaries, veto floors & power tables (paired with metrics_catalog.json)
│   ├── HEARTHAV_LIVE_AUDIT_MAPPING.md               #   Live 72-metric mapping & honest external empirical gap register
│   ├── FINAL_REPORT.md                              #   Executive summary, C0→C_FINAL_KVM progression, H1–H12 ledger, R1–R3 audit trail & plug-in/kit summary
│   ├── LAB_NOTEBOOK.md                              #   Chronological lab notebook (COMPLETE)
│   ├── corpus/                                      #   328-record synthetic corpus & KVM benchmark runner (run_am1_bench.py)
│   ├── gui/                                         #   research_viewer_am1.py (live GTK 3 dashboard)
│   ├── redteam/                                     #   3-round read-only Law 4/5/5b audits (wargame_r1..r3.py -> 188/188 [100%], 0/34 twins FP)
│   ├── reports/                                     #   final_kvm/ JSON + Merkle ledger & 5 300-DPI PNG figures
│   ├── scripts/ & toolkit/                          #   Research tracker, plotting scripts & standalone baseline toolkit tests (18/18 OK)
│   └── state/                                       #   Live state files (STATE.json, hypotheses.json, benchmarks.json, events.jsonl)
│
├── hearthscale_v1/                                  # Session 17: HearthScale v1 Complexity Governance, 12-Unit DAG, ABI & AI-Era Operating Model (H1–H14, C0→M6★)
│   ├── LITERATURE_REVIEW.md                         #   52-citation survey (Ashby, Simon, Brooks, MacCormack, Mo/Cai/Wong DRH, Campbell CogC, Gligoric, Machalica, FFIChecker, SafeFFI, Clopper-Pearson, Vovk-Wang, Ramdas)
│   ├── DEFENSE_METRICS_SPEC.md                      #   Formal definitions & gates for PC_sub, max_SCC, DL_DRH, CogC FNR, ABI cov, TCB freeze, CIRS & Context Compression
│   ├── DESIGN_CONTRACT.md                           #   Canonical contract covering O1–O4 & A1–A4 boundaries
│   ├── FINAL_REPORT.md                              #   Executive summary, C0→M6★ ablation, 18-hypothesis ledger, 3-round Law 4/5/5b audit trail (28 RCs), A3-DIV-001 & revertibility map
│   ├── LAB_NOTEBOOK.md                              #   Auto-rendered chronological lab notebook
│   ├── corpus/                                      #   61-item SHA-256-disjoint governance corpus & KVM benchmark runner
│   ├── gui/                                         #   research_viewer_hs1.py (live GTK 3 dashboard)
│   ├── redteam/                                     #   3-round read-only Law 4/5/5b audits (157 disjoint probes, 218 total items, RC-01..17 + RC2-01..11 -> UNCONDITIONAL ACCEPT)
│   ├── reports/                                     #   c0_kvm/, m6_final/ JSON reports & 4 300-DPI PNG figures
│   ├── scripts/                                     #   research_tracker_hs1.py, init_hypotheses.py & plot_results.py
│   └── state/                                       #   Live state files (STATE.json, hypotheses.json, benchmarks.json, events.jsonl)
│
├── hearthmesh_v2/                                   # Session 14: HearthMesh v2 Battery-Optimal AI-APT & Confused-Deputy Orchestration (H1–H14, M0→M6★)
│   ├── LITERATURE_REVIEW.md                         #   34-citation survey (Vovk-Wang, Ramdas, Shin, Waudby-Smith, Angelopoulos, Goyal, NODLINK, CAPTAIN, ORTHRUS, TAPAS, ProvX, CaMeL, FIDES, Jøsang, Le Sueur-Heiser, eBPF ringbuf)
│   ├── DEFENSE_METRICS_SPEC.md                      #   10 moved-goalpost KPIs & gates (Overall, SwarmR, BTFR, FlashTTD, IdleWakes, Ville, EVSI, Orch, BEEP v2, Parity/ZREG)
│   ├── DESIGN_CONTRACT.md                           #   Exact shared Rust<->Python wire, formula & checkpoint specification
│   ├── FINAL_REPORT.md                              #   Executive summary, M0..M6★ ablation, H1–H14 ledger, 3-round+sign-off audit trail (23 RCs) & revertibility map
│   ├── LAB_NOTEBOOK.md                              #   Auto-rendered chronological lab notebook
│   ├── corpus/                                      #   24 AI-APT threats, 18 benign twins, 10 adv checks, 260 fuzz probes, energy model v2 & KVM/Rust runners
│   ├── gui/                                         #   research_viewer_hm2.py (live GTK 3 dashboard)
│   ├── redteam/                                     #   3-round + sign-off read-only Law 4/5 audits (74 disjoint probes, RC-01..14, RC2-01..07, RC3-01..02 -> UNCONDITIONAL ACCEPT)
│   ├── reports/                                     #   c0_kvm/, c2_kvm/, m6_final/ JSON reports & 4 300-DPI PNG figures
│   ├── scripts/                                     #   research_tracker_hm2.py, init_hypotheses.py & plot_results.py
│   └── state/                                       #   Live state files (STATE.json, hypotheses.json, benchmarks.json, events.jsonl)
│
├── offline_rescue_v2/                               # Session 12: HearthRescue v2 Offline Forensic-First, Cross-View & Battery/Thermal Defense (H1–H12, M0→M6★)
│   ├── LITERATURE_REVIEW.md                         #   46-citation survey (GhostBuster, BlackLotus, LoJax, Tripwire, IMA, Skadron, JESD218B, Miyoshi, Carroll, Le Sueur, Horowitz, Waldmann, Birkl, Miller)
│   ├── DEFENSE_METRICS_SPEC.md                      #   Formal definitions & gates for STR, BTFR, CVR, TTFCF, BEEP, THERM, SENTINEL, UI/FRR, XVIEW
│   ├── FINAL_REPORT.md                              #   Executive summary, M0..M6★ ablation, H1–H12 ledger, 4-round Law 4/5/5b/5c audit trail (27 RCs) & revertibility map
│   ├── LAB_NOTEBOOK.md                              #   Auto-rendered chronological lab notebook
│   ├── corpus/                                      #   92-item SHA-256-deduplicated L1-L7 corpus & benchmark runner
│   ├── gui/                                         #   research_viewer_rescue.py (live GTK 3 dashboard)
│   ├── redteam/                                     #   4-round Independent Read-Only Law 4/5/5b/5c audits (202 disjoint probes, RC-01..27 -> UNCONDITIONAL ACCEPT)
│   ├── reports/                                     #   Captured KVM JSON reports (S12_C0..S12_FINAL_M6) & 300 DPI ablation/Pareto/thermal/convergence PNG figures
│   ├── scripts/                                     #   research_tracker_rescue.py, init_hypotheses.py & plot_results.py
│   └── state/                                       #   Live state files (STATE.json, hypotheses.json, benchmarks.json, events.jsonl)
│
├── process_inspector_v1/                            # Session 11: HearthProc v1 On-Request Process Inspector (H1–H10, M0→M6★)
│   ├── LITERATURE_REVIEW.md                         #   40-citation survey (Cozzi, Kairos, NODLINK, MAGIC, FLASH, io_uring, Good-Turing, Chao1, Miller, Horowitz)
│   ├── DEFENSE_METRICS_SPEC.md                      #   Formal definitions & gates for VCR, MDR, BTFR, FRR, SLR, BEEP, RQ, UIINJ, Overall
│   ├── FINAL_REPORT.md                              #   Executive summary, M0..M6★ ablation, H1–H10 ledger, 3-round Law 4/5/5b audit trail (21 RCs) & revertibility map
│   ├── LAB_NOTEBOOK.md                              #   Auto-rendered chronological lab notebook
│   ├── corpus/                                      #   SHA-256 deduplicated corpus & live KVM stream_deep_scan benchmark runner
│   ├── gui/                                         #   research_viewer_proc.py (live GTK 3 dashboard)
│   ├── redteam/                                     #   3-round Independent Read-Only Law 4/5/5b audits (140 disjoint probes, RC-01..21 -> UNCONDITIONAL ACCEPT)
│   ├── reports/                                     #   Captured KVM JSON reports (S11_C0..S11_C4) & 300 DPI ablation/Pareto/coverage/convergence PNG figures
│   ├── scripts/                                     #   research_tracker_proc.py, init_hypotheses.py, record_c0.py, record_m4_m5.py, finalize_s11.py & plot_results.py
│   └── state/                                       #   Live state files (STATE.json, hypotheses.json, benchmarks.json, events.jsonl)
│
├── silent_silicon_v1/                               # Session 10: Phase 2 Silent Silicon & Surgical Isolation (2A–2D + No-SB TPM2, H1–H17★)
│   ├── LITERATURE_REVIEW.md                         #   30-citation survey (Parno S&P, Boone TPM Genie, TCG TPM2, Garfinkel, TUF, Rodeh Btrfs, Sweeney XFS, LUKS2, Sandlock, Landlock, CaMeL, FIDO2, Weiss/Whisper Leak/PromptEcho, Vovk-Wang, Herley, Horowitz)
│   ├── DEFENSE_METRICS_SPEC.md                      #   Formal definitions & gates for STTR, SZPR, PTAG, ACTD, SILO, BEEP, BTFR, Overall
│   ├── FINAL_REPORT.md                              #   Executive summary, M0..M6★+NoSB ablation, H1–H17★ ledger, 6-round Law 4/5/5b/5c audit trail (30 RCs) & revertibility map
│   ├── LAB_NOTEBOOK.md                              #   Auto-rendered chronological lab notebook
│   ├── corpus/                                      #   272-item deduplicated KVM corpus, ablation & offline Rust/Clang 18 proof runners
│   ├── gui/                                         #   research_viewer_ss.py (live GTK 3 dashboard)
│   ├── redteam/                                     #   6-round Independent Read-Only Law 4/5/5b/5c audits (146 disjoint probes, 418 total items, RC-01..30 -> UNCONDITIONAL ACCEPT)
│   ├── reports/                                     #   Captured KVM & Rust JSON reports (S10_C0..S10_C7) & 300 DPI Pareto/ablation/convergence/footprint PNG figures
│   ├── scripts/                                     #   research_tracker_ss.py, init_hypotheses.py, finalize_s10.py & plot_results.py
│   └── state/                                       #   Live state files (STATE.json, hypotheses.json, benchmarks.json, events.jsonl)
│
├── quiet_shield_v1/                                 # Session 9: Phase 1 Zero-Friction APT Closure (1A–1E, H1–H12★)
│   ├── LITERATURE_REVIEW.md                         #   27-citation survey (YAMA/memfd/io_uring, BPF LSM, Metwally Space-Saving, Deception/Honeyfiles, e-Values, Horowitz, Le Sueur)
│   ├── DEFENSE_METRICS_SPEC.md                      #   Formal definitions & gates for OZCR, KSIR, MWER, TKCR, QSDP, BEEP, BTFR, FRLA, ZREG
│   ├── FINAL_REPORT.md                              #   Executive summary, M0..M6 ablation, H1–H12★ ledger, 7-round Law 4/5 R7 audit trail (27 RCs) & revertibility map
│   ├── LAB_NOTEBOOK.md                              #   Auto-rendered chronological lab notebook
│   ├── corpus/                                      #   240-item deduplicated KVM corpus, ablation & live M6 runners
│   ├── gui/                                         #   research_viewer_qs.py (live GTK 3 dashboard)
│   ├── redteam/                                     #   7-round Independent Read-Only Law 4/5 R7 audits (138 disjoint probes, 378 total items, RC-01..27 -> UNCONDITIONAL ACCEPT)
│   ├── reports/                                     #   Captured KVM & Rust JSON reports (S9_C0..S9_C11) & 300 DPI Pareto/ablation/workstream/audit PNG figures
│   ├── scripts/                                     #   research_tracker_qs.py, cycle recorders, finalize_s9.py & plot_results.py
│   └── state/                                       #   Live state files (STATE.json, hypotheses.json, benchmarks.json, events.jsonl)
│
├── hearthsetup_v1/                                  # Session 8: Progressive P0–P5 Self-Protecting, Crash-Safe, Cross-Distro & Battery-Optimal Installer (H1–H16★)
│   ├── LITERATURE_REVIEW.md                         #   24-citation survey (TUF, in-toto, Nix, Parno, Karantzas, fs-verity, BPF LSM, Pillai OSDI, Wei-Pu FAST, Trojan Source, Horowitz, Le Sueur)
│   ├── DEFENSE_METRICS_SPEC.md                      #   Formal definitions & gates for STPR, TXSR, TUAX, OSDC, BEEP, BTFR, FRLA, ZREG
│   ├── FINAL_REPORT.md                              #   Executive summary, M0..M6 ablation, H1–H16★ ledger, 9-round Law 4/5h audit trail (62 RCs) & revertibility map
│   ├── LAB_NOTEBOOK.md                              #   Auto-rendered chronological lab notebook
│   ├── corpus/                                      #   334-item deduplicated KVM corpus, ablation & live M6 runners
│   ├── gui/                                         #   research_viewer_setup.py (live GTK 3 dashboard)
│   ├── redteam/                                     #   9-round Independent Read-Only Law 4/5..5h audits (204 disjoint probes, 538 total items, RC-01..62 -> UNCONDITIONAL ACCEPT)
│   ├── reports/                                     #   Captured KVM JSON reports (S8_C0..S8_C12) & 300 DPI Pareto/ablation/ratchet/convergence PNG figures
│   ├── scripts/                                     #   research_tracker_setup.py, cycle recorders, finalize_s8.py & plot_results.py
│   └── state/                                       #   Live state files (STATE.json, hypotheses.json, benchmarks.json, events.jsonl)
│
├── personalization/                                 # Session 8 · Desktop themes, earcons and warning legibility
│   ├── DEFENSE_METRICS_SPEC.md                       #   Engineering criteria and H1b design amendment
│   ├── LITERATURE_REVIEW.md                         #   Peer-reviewed evidence and contrary findings
│   ├── FINAL_REPORT.md                              #   Measurements, design reviews and reproduction
│   ├── STUDY_PROTOCOL.md                            #   Proposed paired study, no participant data
│   ├── LAB_NOTEBOOK.md                              #   Chronological record
│   ├── gui/                                         #   Research viewer and temporary profile preview
│   ├── reports/                                     #   GTK checks, example screens and listening sample
│   ├── scripts/                                     #   Measurement, tracker, audio and paired analysis
│   └── state/                                       #   KVM cycles, hypothesis cards and events
│
├── hearthmesh_v1/                                   # Session 7: Cross-Subsystem Causal Cohesion, OP-eFuse & VoI Orchestration (H1–H13★)
│   ├── LITERATURE_REVIEW.md                         #   26-citation survey (HOLMES, POIROT, NoDoze, RapSheet, NODLINK, Goyal NDSS, Vovk-Wang AoS, Ramdas, Angelopoulos, Krause-Guestrin, Horowitz, Le Sueur)
│   ├── DEFENSE_METRICS_SPEC.md                      #   Formal definitions & gates for CPDR, BTFR, CUEE, AERS, BEEP, FRLA, PRVS, ZREG
│   ├── FINAL_REPORT.md                              #   Executive summary, M0..M6 ablation, H1–H13★ ledger, 6-round Law 4/5e audit trail & revertibility map
│   ├── LAB_NOTEBOOK.md                              #   Auto-rendered chronological lab notebook
│   ├── corpus/                                      #   26-scenario synthetic multi-plane corpus, Horowitz/Carroll/LeSueur energy model, KVM & Rust M6 runners
│   ├── gui/                                         #   research_viewer_mesh.py (live GTK 3 dashboard)
│   ├── redteam/                                     #   6-round Independent Read-Only Law 4/5-5e audits (100 disjoint probes, 100/100 EQ parity, RC-01..36 -> UNCONDITIONAL ACCEPT)
│   ├── reports/                                     #   Captured KVM & Rust JSON reports (S7_C0..S7_C8) & Pareto/latency/convergence PNG figures
│   ├── scripts/                                     #   research_tracker_mesh.py, cycle recorders & plot_results.py
│   └── state/                                       #   Live state files (STATE.json, hypotheses.json, benchmarks.json, events.jsonl)
│
├── hearthwall_v2/                                   # Session 6: Adaptive, Stateful, Battery-Optimized & Deceptive Firewall (H1–H11★)
│   ├── LITERATURE_REVIEW.md                         #   25-citation survey (Jung S&P, Ramdas, Cormode, Cohen-Strauss, Provos, SipHash, XDP, Horowitz, Balasubramanian, PentestGPT)
│   ├── DEFENSE_METRICS_SPEC.md                      #   Formal definitions & gates for APDR, BTFR, DCPE, SPOF, BEEP, FRLA, PRVS, ZREG
│   ├── FINAL_REPORT.md                              #   Executive summary, M0..M6 ablation, H1–H11 ledger, 4-round Law 4/5 audit trail & revertibility map
│   ├── LAB_NOTEBOOK.md                              #   Auto-rendered chronological lab notebook
│   ├── corpus/                                      #   22-scenario synthetic network corpus, Horowitz/Balasubramanian energy model, KVM & Rust M6 runners
│   ├── gui/                                         #   research_viewer_wall.py (live GTK 3 dashboard)
│   ├── redteam/                                     #   4-round Independent Read-Only Law 4/5a-5c audits (52 unseen probes, RC-01..27 -> Law 5c UNCONDITIONAL ACCEPT)
│   ├── reports/                                     #   Captured KVM & Rust JSON reports (S6_C0..S6_C6) & Pareto/latency/audit PNG figures
│   ├── scripts/                                     #   research_tracker_wall.py, cycle recorders & plot_results.py
│   └── state/                                       #   Live state files (STATE.json, hypotheses.json, benchmarks.json, events.jsonl)
│
├── memory_inspector_v1/                             # Session 5: Battery-Optimized Live Process Memory Inspection (H1–H9c)
│   ├── LITERATURE_REVIEW.md                         #   18-citation survey (Cozzi S&P, Block DFRWS, Pagani USENIX, Horowitz ISSCC, etc.) + 4 Linux 6.8 discoveries
│   ├── DEFENSE_METRICS_SPEC.md                      #   Formal definitions & gates for IMTR, BTFR, EVSR, CIFA, BEEP, NDPS, FRLA, ZREG
│   ├── FINAL_REPORT.md                              #   Executive summary, 11-architecture ablation, H1–H9c ledger & revertibility map
│   ├── LAB_NOTEBOOK.md                              #   Auto-rendered chronological lab notebook
│   ├── corpus/                                      #   Real compiled C/ELF + Python live-process KVM corpus (11 threats, 9 benign twins, 8 Plane-A/B stealth, 100-proc battery load)
│   ├── gui/                                         #   research_viewer_mem.py (live GTK 3 dashboard)
│   ├── redteam/                                     #   4-round Independent Read-Only QA Law 4/5a-5c audits (44 probes, RC-1..19 -> Law 5c ACCEPT)
│   ├── reports/                                     #   Captured KVM VM JSON reports (S5_C0..S5_C7) & Pareto/latency/audit PNG figures
│   ├── scripts/                                     #   research_tracker_mem.py & plot_results.py
│   └── state/                                       #   Live state files (STATE.json, hypotheses.json, benchmarks.json, events.jsonl)
│
├── immune_ml_v2/                                    # Session 4: Battery-Efficient Liquid ML & Closed-Loop Active Healing (H1–H7h)
│   ├── LITERATURE_REVIEW.md                         #   17-citation survey (Hasani LTC/CfC, Lechner NCP, minGRU, Mamba, Horowitz, Delta-LIF, Conformal PID, e-Values)
│   ├── DEFENSE_METRICS_SPEC.md                      #   Formal definitions & gates for TKCR, BTFR, IDTR, HEBG, BEEP, APDR, FRLA, ZREG
│   ├── FINAL_REPORT.md                              #   Executive summary, 19-model ablation, H1–H7h ledger & revertibility map
│   ├── LAB_NOTEBOOK.md                              #   Auto-rendered chronological lab notebook
│   ├── corpus/                                      #   1,440-hash disjoint corpus, 60k-tick battery workload & KVM benchmark runner
│   ├── experiments/                                 #   19-model training & ablation suite (M0..M10f) + exported UINT8 weights
│   ├── gui/                                         #   research_viewer_immune.py (live GTK 3 dashboard)
│   ├── redteam/                                     #   8-round Independent Read-Only Red-Team Law 4/5 audits (200 probes -> Law 5h ACCEPT)
│   ├── reports/                                     #   Captured KVM VM JSON reports (S4_C0..S4_C11) & Pareto/progression PNG figures
│   ├── scripts/                                     #   research_tracker_immune.py & plot_ablation.py
│   └── state/                                       #   Live state files (STATE.json, hypotheses.json, benchmarks.json, events.jsonl)
│
├── scanner_v5/                                      # Session 3: Custom Scanner v5 R&D (Excl. ClamAV, H1–H11b)
│   ├── DEFENSE_METRICS_SPEC.md                      #   Formal definitions & gates for DTR, FPR, DCFI, PRCF, MOIR, FRLA, PYRS, ZREG
│   ├── FINAL_REPORT_V5.md                           #   Executive summary, H1–H11b hypothesis ledger & revertibility map
│   ├── LAB_NOTEBOOK.md                              #   Auto-rendered chronological lab notebook
│   ├── corpus/                                      #   481-case corpus, KVM benchmark runner & offline Rust parity harness
│   ├── gui/                                         #   research_viewer_scanner.py (live GTK 3 dashboard)
│   ├── redteam/                                     #   3-round Independent Read-Only Red-Team Law 5 audits (H7 90 + H9 20 + H11 12 -> ACCEPT)
│   ├── reports/                                     #   Captured KVM VM & offline Rust JSON baselines through S3_C5_FINAL_VERIFIED
│   ├── scripts/                                     #   research_tracker_scanner.py (atomic JSON/JSONL ledger CLI)
│   └── state/                                       #   Live state files (STATE.json, hypotheses.json, benchmarks.json, events.jsonl)
│
├── hearthshell_v4/                                  # Session 2: 7 Moved-Goalpost Defense Indicators (H13–H21b)
│   ├── DEFENSE_METRICS_SPEC.md                      #   Formal definitions & thresholds for EFI, MIR, PLRD, KCC, ADSS, SCLH, TLDC
│   ├── FINAL_REPORT_V4.md                           #   Executive summary, hypothesis ledger & revertibility map
│   ├── LAB_NOTEBOOK.md                              #   Auto-rendered chronological lab notebook
│   ├── corpus/                                      #   290-case corpus, 24 live VM checks, 261 TLDC/fuzz checks, runner & baseline
│   ├── gui/                                         #   research_viewer_v4.py (live GTK 3 dashboard)
│   ├── redteam/                                     #   110-check Wargame (H20) + 12-probe Generalization (H21b) + ACCEPT sign-off
│   ├── scripts/                                     #   research_tracker_v4.py (atomic JSON/JSONL ledger CLI)
│   └── state/                                       #   Live state files (STATE.json, hypotheses.json, benchmarks.json, events.jsonl)
│
├── hearthshell_v3/                                  # Session 1: Bash Inspector v3 Upgrade (H1–H12)
│   ├── FINAL_REPORT.md                              #   Executive summary, H1–H12 ledger & revertibility map
│   ├── LAB_NOTEBOOK.md                              #   Auto-rendered chronological lab notebook
│   ├── corpus/                                      #   679-case 10-category corpus + benchmark_runner.py
│   ├── gui/                                         #   research_viewer.py (live GTK 3 dashboard)
│   ├── reports/                                     #   Red-Team Waves 1–3, Cycle 5 Wargame, H12 final audit scripts & reports
│   ├── scripts/                                     #   research_tracker.py
│   └── state/                                       #   Live state files
│
└── old/                                             # Prior Graduated R&D Programs (Dec 18–20, 2026)
    ├── README.md                                    #   Archive index mapping each program to its production HearthAV/ subsystem
    ├── core_hearthprobe/                            #   Core HearthProbe v4 & Linux Immune Healing R&D
    ├── bash_inspector_v1_v2/                        #   Original HearthShell v1/v2 R&D
    ├── firewall/                                    #   HearthWall stateful firewall & DPI R&D
    ├── immune/                                      #   HearthImmune active containment & healing R&D
    └── offline_boot/                                #   HearthBoot offline cross-view & forensics R&D
```

---

## Published Research Papers

| Date | Program | Release Target | Headline Verified Outcome (Air-Gapped KVM VM) | Paper |
| :---: | :--- | :---: | :--- | :--- |
| **2026-12-30** | **HearthProof H1 and Unified Threat Detection C0** | Research branch | 75/75 independent host dispositions. Eleven exports replayed in two guest boots. Eight laboratory decisions became unknown under the measured observation projection. | [What can HearthAV prove from an observation?](papers/2026-12-30_HEARTHPROOF_H1_AND_UNIFIED_C0.md) |
| **2026-12-29** | **HearthAV Refinement Audit v1** | `main` | Zero-ClamAV, zero-allowlist TESSERACT audit (`H1`–`H17`, [ADR-0005](../HearthAV/docs/adr/0005-static-fp-parity-latency-and-deep-calibration.md), frozen `39088abb`) on `HearthAV-Research-Data` (`121b5a3`): held-out `test` (`N=67,606`, `4/4` RT) Py FPR **`0.0577%`** (`68.91%` cleared, `PPV@1e-4=13.50%`), Rs **`0.0991%`** (`37.50%`, McNemar $p=1.065\times10^{-3}$ APT/doc parity lag), `0/1,232` clean FPs, Kali OOD RT `106.53%` Py / `99.01%` Rs, Deep benign unowned MVM **`0/437` (`0.00%`, `10.7×` risk separation)**, Ambient ML v2 **`0/47,424`** alerts (`71.17%` calm-skip, `P12` norm `0.9948→0.7562`, synthetic wakes `true/true`), Law 4/5 `UNCONDITIONAL ACCEPT` (`34/34` probes, `100%` parity), three-tier overfixing verdict | [Read Paper](papers/2026-12-29_HEARTHAV_REFINEMENT_AUDIT_V1_PAPER.md) |
| **2026-12-28** | **HearthAudit v1 (Session 18)** | `main` | Epistemic 72-metric auditing (`D1`–`D12`, `H1`–`H12`, zero-TCB `HearthAV/tools/audit_lab/` + `hearthaudit.py`, `+0` TCB LOC at `147,463`): `10/10` KPIs PASS (`H1=PASS`), live coverage `8.33% → 43.06%` (`31/72`), `mean_u 0.9201 → 0.6060` (`auto_mean_u = 0.0848`), anti-cheat `41.38% → 100.0%`, `H4` raw `1/14` falsified → `H4b` `14/14` (`0/34` twins FP), RFC 6962 Merkle `SAV-Audit` (`10/10` tamper caught, 50k+ Ville trials `CP95_U <= 0.005204`), Elder BTFR `0/33` (`0.00%`), CIRS `12/12` recall & `22.76×` mean speedup (`16.12 ms` warm `S0` p99), caught & fixed real `AM-23` $O(n^2)$ DoS (`hearthshell_words.py`, CogC `302 → 300`) + `AM-57` ZW bypass (`offline_report.py`, `+0` LOC), 3-round Law 4/5/5b Red-Team `188/188` (`100.00%`, `0` open findings), and turnkey [`benchmarks/systemwide-efficacy/`](../benchmarks/systemwide-efficacy/README.md) kit | [Read Paper](papers/2026-12-28_HEARTHAUDIT_V1_EPISTEMIC_AUDITING_PAPER.md) |
| **2026-12-27** | **HearthScale v1 (Session 17)** | `research/hearthscale-v1` | Complexity governance (`O1`–`O4`, `A1`–`A4`): 12-unit 4-stratum DAG (`PC_sub 91.0% → 37.5%`, `max_SCC 9 → 1`, `upward 29 → 0`, `DL_DRH 0.1001 → 0.6231` [**6.22×**]), `CogC>50 FNR 98.24% → 0.00%`, polyglot ratchets `25% → 100%`, manual registration `11 → 1` (`100%` 5-ed. parity), ABI coverage `5.26% → 84.21%` (**`32/32` active core**, caught `A3-DIV-001`), TCB/legacy BPF SHA-256 freeze, `36.0×` context packs, `100%` CIRS HR recall (`25.7%` T0+T1 fast path), `26.5×` KVM cache speedup, and 3-round Law 4/5/5b `UNCONDITIONAL ACCEPT` (`218` unique items, `115/124` RT catch, `0/33` FP) | [Read Paper](papers/2026-12-27_HEARTHSCALE_V1_COMPLEXITY_GOVERNANCE_PAPER.md) |
| **2026-12-27** | **HearthMesh v2 (Session 14)** | `main` | Battery-optimal, anytime-valid cross-subsystem orchestration against autonomous AI APTs & confused-deputy agents (`CTEG-2` `SessionCluster`, `OP-eFuse v2`, `EVSI-Cue v2`, `BenignRole` envelope revocation, `BPF_RB_NO_WAKEUP` + `<1 ms` push-wake, HMAC-SHA256 `CLOCK_BOOTTIME` checkpoints, `hearth_mesh_bridge.py`, `hearthd/mesh_orch.rs`): `34.37% → 98.44%`, `SwarmR 4.17% → 95.83%`, `BTFR 11.11% → 0.00%`, `FlashTTD 12,500 → 1.04 ms` (**12,019×**), `IdleWakes 5,400 → 240/hr` (**22.5×**), `Ville 100%` (`α̂₂₀=0.0051`), `Orch 100%`, `0.732 J/hr` KVM (**35.25×**↓ vs `M1`) / `1.142 J/hr` Rust (**22.59×**↓), `p50=0.024 µs` / `p99=1.849 µs` (`5k storm p99=3.34 µs`), `603,392 B`, `100%` Rust↔Python `EQ` parity (`42/42` corpus + `70/70` EVSI), `74`-probe 3-round+sign-off Law 4/5 UNCONDITIONAL `ACCEPT` (`23` RCs closed, `0` overlap) | [Read Paper](papers/2026-12-27_HEARTHMESH_V2_AUTONOMOUS_AI_APT_BATTERY_ORCHESTRATION_PAPER.md) |
| **2026-12-27** | **HearthRescue v2 (Session 12)** | `research/offline-rescue-v2` | Forensic-First, live-instantiated `V_live↔V_off` cross-view handoff, tri-domain thermal/battery (`H10b`), anchored multi-distro provenance, multi-FS (`ext4`/`btrfs`/`xfs`) & ClamAV-Last offline Rescue (`rescue_power_therm.py`, `rescue_provenance.py`, `rescue_pipeline.py`, `host.py`, `controller.py`, `app.py`, `offline_ui.py`): `STR 10.0% → 100.0%`, `BTFR 6.25% → 0.00%`, `CVR 86.5%`, `TTFCF 2,532.85 s → 2.50 s` (**1,013×**), `BEEP 33.21% → 100.0%` (`75.25 → 14.22 Wh` Full = **5.29×**, Quick = **413.86×**, `0.0 J/hr` idle), `THERM 100.0%` (`0.0 s` HW throttle & overshoot, `0.00 °C²` var), `SENT 100.0%`, `UI/FRR 100.0%`, `XVIEW 100.0%` (`9/9` KPIs PASS; `98.92%` raw / `100.00%` gate-norm), `202/202` 4-round Law 4/5/5b/5c UNCONDITIONAL `ACCEPT` (`27/27` RCs closed, `29/29` benign twins clean, `0` overlap) | [Read Paper](papers/2026-12-27_HEARTHRESCUE_V2_OFFLINE_FORENSICS_BATTERY_PAPER.md) |
| **2026-12-27** | **HearthProc v1 (Session 11)** | `research/process-inspector-v1` | On-request (`0.0 J/hr` idle) plain-English Process Inspector (`proc_inspect_rules.py`, `proc_inspect_vocab.py`, `proc_inspect.py`, `desktop_processes.py`, `hearthshell_python_ast.py` `prctl` AST allowlist): `43.16% → 99.40%` (`M0→M6★`), `VCR 100%` (`CP95 <= 0.49%`, `2.11 ms` warm SQLite), `MDR 100%`, `BTFR 0.00%`, `FRR 0.00%`, `SLR 0.00%`, `BEEP 95%` (`TTFT_250 = 66.15 ms`, `TTDC_4w = 140.67 ms` live), `RQ 100%` (`FKGL 6.68`, `0.00` acronyms/100w), `UIINJ 100%`, `140/140` 3-round Law 4/5/5b UNCONDITIONAL `ACCEPT` (`21/21` RCs closed, `14/14` benign twins clean) | [Read Paper](papers/2026-12-27_HEARTHPROC_V1_PROCESS_INSPECTOR_RESEARCH_PAPER.md) |
| **2026-12-27** | **Silent Silicon v1 (Session 10)** | `research/silent-silicon-v1` | Phase 2 Silent Silicon & Surgical Isolation (`2A–2D` + No-SB TPM 2.0 `ProfileC`, `M0→M6★+NoSB / H17★`): zero-unsafe HW TPM 2.0 SRK-salted AES-128-CFB128 `Unseal`/`Quote`/`PolicyAuthorize` across Profiles A/B & `MeasuredNoSecureBoot` `ProfileC` (UEFI-SB-off + Legacy BIOS + `--tpm-policy` Stage 0), live `offline_firmware_state` (incl. Legacy BIOS + 5B `SecureBoot`), external OpenPGP v4 `V_pkg` anchor + `/var/lib/dpkg/` Tier-A, stdlib `/dev/tpmrm0` `crossview_snap.py`, zero-unsafe Btrfs/XFS/LUKS1+2 RawFS, unprivileged Landlock+DNS-suffix `hearth-ctl run --zone dev\|agent`, 0 B RAM monotonic `BenignRole` revocation + `E_sys` anti-hijack, expanded O(1) `policy.h` `STARTUP` & `authority*.json`, FIDO2 `sk-ssh-ed25519` `SSHSIG` + non-cached Polkit across MCP/CLI/unlock/immune + decoy-safe SSH-SK migration, and `64 KiB` 2-tier anti-eviction TLS 1.3 + QUIC Agentic C2 turn-taking FSM wired into unified Rust+Python `HearthMesh`: `22.19% → 100.00%`, `STTR 5.36% → 100%`, `SZPR 1.92% → 100%`, `PTAG 6.82% → 100%`, `ACTD 0% → 100%`, `SILO 25% → 100%`, `BEEP 64% → 100%`, `BTFR 0.00%`, `0` idle wakes/hr, `0.115 J/hr` (**146.4×**↓ vs `M2`), `545/545` Rust/Clang 18 eBPF PASS (`10/10` flags, `0` warnings), `146`-probe 6-round Law 4/5/5b/5c UNCONDITIONAL `ACCEPT` (`418` disjoint items, `RC-01..30` closed, `0/34` RT benign FP) | [Read Paper](papers/2026-12-27_HEARTHAV_SILENT_SILICON_PHASE2_RESEARCH_PAPER.md) |
| **2026-12-27** | **Quiet Shield v1 (Session 9)** | `research/quiet-shield-v1` | Phase 1 Zero-Friction APT Closure (`1A–1E`, `M0→M6 / H12★`): anti-fingerprinting deception (`7.965 b/B` PDFs, host-salted Mirage, `0x103` LSM labels), `ProtectHome=read-only` + `CLOCK_BOOTTIME` single-use immune IPC, bidirectional authenticated `/run/hearthd/uid-<uid>/wall-cues` + non-`MEMFD` corroborated exfil severing, `<= 2 KiB` Space-Saving `FloodAttributor` + `18+` BPF hook self-protection + FUSE userns gate + unified `1000..=65533` UIDs, and `90-hearthav-quiet-shield.conf` (`yama=1`, `io_uring=1`, `memfd_noexec=1`): `21.90% → 100.00%`, `OZCR 20.8% → 100%`, `KSIR 3.1% → 100%`, `MWER 11.1% → 100%`, `TKCR 0% → 100%`, `QSDP 10.7% → 100%`, `BEEP 40% → 100%`, `BTFR 0.00%`, `0` idle wakes/hr, `0.022 J/hr` (**837×**↓ vs `M2`), `pred_p99 = 0.0591 ms`, `486/486` Rust/eBPF PASS, `138`-probe 7-round Law 5 R7 UNCONDITIONAL `ACCEPT` (`378` disjoint items, `RC-01..27` closed) | [Read Paper](papers/2026-12-27_HEARTHAV_QUIET_SHIELD_PHASE1_RESEARCH_PAPER.md) |
| **2026-12-26** | **HearthSetup v1 (Session 8)** | `4.1.0~rc2~dev6.4.10` | 8 installer self-protection, safety, terminal/distro & battery metrics (`M0→M6 / H16★`, `P0–P5` monotonic ratchet + `boot_id` HMAC leases + 18-hook `self.bpf.c` `512`-slot `protected_disk` + Pillai `fsync` + adaptive `0 Hz` TUI + universal distro/GRUB/BLS + sealed incremental Cargo cache): `52.72% → 100.00%`, `STPR 12.5% → 100.0%`, `BTFR 50.0% → 0.00%`, update energy `8,117.1 → 10.9 J` (**742.3×**↓), steady energy `14.63 → 0.01936 J/hr` (**755.8×**↓ vs `M0`, **27,024.1×**↓ vs `M1`), idle TUI wakes `24,000 → 0/hr`, `op_p99 = 0.897 ms`, `204`-probe 9-round Law 5h `ACCEPT` (`538` disjoint items, `RC-01..62` closed) | [Read Paper](papers/2026-12-26_HEARTHSETUP_V1_FORTRESS_INSTALLER_PAPER.md) |
| **2026-12-26** | **Desktop appearance and sound (Session 8)** | Branch candidate | KVM verified 7 looks, 8 banks and 168 distinct clips. GTK checks covered 56 audible pairings, seven silent choices and [42 Bash inspector views](personalization/FINAL_REPORT.md#bash-inspector-gallery). Human study pending. | [Read paper](papers/2026-12-26_HEARTHAV_DESKTOP_PERSONALIZATION.md) |
| **2026-12-26** | **HearthMesh v1 (Session 7)** | `4.1.0~rc2~dev6.4.9` | 8 cross-subsystem cohesion & battery metrics (`M0→M6 / H13★`, zero-unsafe Rust `hearth-fusion::mesh` + `hearthd` + bit-exact `hearth_mesh.py`/`monitor.py`): `67.80% → 100.00%`, `CPDR 21.4% → 100.0%`, `BTFR 0.00%`, `CUEE 0% → 100%` (`23.0×` faster TTD), `AERS 57.1% → 100%`, energy `1.670 → 0.07346 J/hr` (**22.7×** below `M0` silos, **1,314.9×** below `M1` eager EDR, `0` idle wakes/hr, `502.5 KiB <= 512 KiB`, `0.890 µs` p99), `100`-probe 6-round Law 5e `ACCEPT` (`100/100 EQ` parity, `RC-01..36` closed) | [Read Paper](papers/2026-12-26_HEARTHMESH_V1_COHESIVE_APT_DEFENSE_PAPER.md) |
| **2026-12-26** | **HearthWall v2 (Session 6)** | `4.1.0~rc2~dev6.4.8` | 8 firewall, deception & battery metrics (`M0→M6 / H11★`, zero-unsafe Rust `hearth-wall::inbound` + Clang 18 `wall_xdp.bpf.c` + `firewall_adaptive.py`): `64.15% → 100.00%`, `APDR 25.0% → 100.0%`, `BTFR 0.00%`, `DCPE 0% → 100%` (`2.507 b` MTD, `18.0×` tarpit), `SPOF 16.7% → 100%`, energy `5.924 → 0.2246 J/hr` (**26.4×** vs `M0`, **66.4×** vs `M1`, **266.7×** vs `M2`, `0` idle wakes, `493.0 KiB`, `0.349 µs` p99), `52`-probe 4-round Law 5c `ACCEPT` (`RC-01..27` closed) | [Read Paper](papers/2026-12-26_HEARTHWALL_V2_ADAPTIVE_DECEPTIVE_FIREWALL_PAPER.md) |
| **2026-12-25** | **HearthMem v1 (Session 5)** | `4.1.0~rc2~dev6.4.7` | 8 live-memory & battery metrics (`M0→H9c★`, zero-`smaps` binary PTE + Tier-00 `schedstat`, zero `SIGSTOP`, zero swap-ins): `62.18% → 99.72%`, `IMTR 27.3% → 100%`, `BTFR 0.00%`, `EVSR 50% → 100%`, `CIFA 0% → 100%`, energy `30.95 → 14.63 J/hr` (**2.12×** below baseline `M0`, **174.1×** below brute-force `M1`, `100%` skip, `0.113%` CPU, `9.92 ms` p99), `44/44` 4-round Law 5c `ACCEPT` (`RC-1..19` closed) | [Read Paper](papers/2026-12-25_HEARTHAV_MEMORY_INSPECTOR_V1_RESEARCH_PAPER.md) |
| **2026-12-25** | **HearthImmune ML v2 (Session 4)** | `4.1.0~rc2~dev6.4.6` | 8 immune-ML/battery metrics (`M0→M10f`, `150` NNZ, `81.48%` sparse, `804 B` L1d): `70.70% → 99.21%`, `TKCR 25% → 100%`, `BTFR 0.00%` (`0/560`), `IDTR 62.5% → 100%`, `HEBG 30% → 93.65%` (`11/78` files, `0%` FCR), energy `55.29 → 17.21 uJ/hr` (**3.2×** vs baseline, **43.0×** vs dense ODE-LTC, `92.3%` skip), `200`-probe 8-round Law 5h `ACCEPT` | [Read Paper](papers/2026-12-25_HEARTHIMMUNE_ML_V2_LIQUID_BATTERY_PAPER.md) |
| **2026-12-25** | **Custom Scanner v5 (Session 3, Excl. ClamAV)** | `4.1.0~rc2~dev6.4.5` | 8 custom-scanner metrics: `75.68% → 100.00%`, `DCFI 25.71% → 100.00%`, `PRCF 46.67% → 100.00%`, KVM `static_p99` `175.41 → 37.99 ms` (**4.6×**), `PYRS 100%` (`0` panics), `122/122` unseen Red-Team Law 5 `ACCEPT` (`603/603` total) | [Read Paper](papers/2026-12-25_HEARTHAV_CUSTOM_SCANNER_V5_RESEARCH_PAPER.md) |
| **2026-12-25** | **HearthShell v4 (Session 2)** | `4.1.0~rc2~dev6.4.4` | 7 moved-goalpost indicators: `51.26% → 100.00%`, warm Phase-2 broker `p99 = 15.06 ms` (**10.3×**), 200 fuzz `max = 35.64 ms` (**60.6×**), `122/122` unseen Red-Team `ACCEPT`, `100.00%` v3 zero regression | [Read Paper](papers/2026-12-25_HEARTHSHELL_V4_MOVED_GOALPOST_DEFENSE_PAPER.md) |
| **2026-12-25** | **HearthShell v3 (Session 1)** | `4.1.0~rc2~dev6.4.3` | 679 corpus + 10 live PKI: `73.17% → 100.00%`, Non-CLI FPR `30.49% → 0.00%`, 2,171-cmd C11 `mmap` Atlas (`445 KiB`), `210/210` unseen Red-Team `ACCEPT` | [Read Paper](papers/2026-12-25_HEARTHSHELL_V3_BASH_INSPECTOR_RESEARCH_PAPER.md) |
| **2026-12-20** | **Linux Immune Healing (Archived)** | `4.1.0~rc2~dev6.4` | Blue-team non-destructive breach remediation doctrine & `HearthImmune` architecture | [Read Monograph](old/core_hearthprobe/LINUX_IMMUNE_HEALING_RESEARCH.md) |
| **2026-12-18** | **HearthProbe R0–R5 (Archived)** | `4.1.0~rc2~dev6.x` | Deep static polyglot/ELF/entropy inspection engine (`HearthProbe-Py` & Rust `hearth-probe`) | [Read Report](old/core_hearthprobe/RESEARCH_REPORT.md) |

---

## Common Commands (Copy & Run)

```sh
# 1. Verify the reusable air-gapped KVM VM lab (~5 s)
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py smoke

# 1a. Launch the Session 18 (HearthAudit v1) viewer, run S0 census, or preview the turnkey efficacy kit
python3 research/auditing-methods/gui/research_viewer_am1.py
python3 HearthAV/tools/hearthaudit.py run --tier S0 --json
python3 -IB benchmarks/systemwide-efficacy/run_systemwide_efficacy.py --plan

# 1b. Launch the Session 17 (HearthScale v1) Live GTK 3 Scientific Research Viewer & audit CLI
python3 research/hearthscale_v1/gui/research_viewer_hs1.py
python3 HearthAV/tools/hearthscale.py audit

# 2. Launch the Session 14 (HearthMesh v2) Live GTK 3 Scientific Research Viewer
python3 research/hearthmesh_v2/gui/research_viewer_hm2.py

# 3. Launch the Session 12 (HearthRescue v2) Live GTK 3 Scientific Research Viewer
python3 research/offline_rescue_v2/gui/research_viewer_rescue.py

# 3. Launch the Session 10 (Silent Silicon v1) Live GTK 3 Scientific Research Viewer
python3 research/silent_silicon_v1/gui/research_viewer_ss.py

# 3. Launch the Session 9 (Quiet Shield v1) Live GTK 3 Scientific Research Viewer
python3 research/quiet_shield_v1/gui/research_viewer_qs.py

# 3. Launch the Session 8 (HearthSetup v1) Live GTK 3 Scientific Research Viewer
python3 research/hearthsetup_v1/gui/research_viewer_setup.py

# Launch the Session 8 personalization viewer or try the controls in a temporary profile
python3 -IB research/personalization/gui/viewer.py
python3 -IB research/personalization/gui/preview.py --theme xp

# 3. Launch the Session 7 (HearthMesh v1) Live GTK 3 Scientific Research Viewer
python3 research/hearthmesh_v1/gui/research_viewer_mesh.py

# 3. Launch the Session 6 (HearthWall v2) Live GTK 3 Scientific Research Viewer
python3 research/hearthwall_v2/gui/research_viewer_wall.py

# 3. Launch the Session 5 (HearthMem v1) Live GTK 3 Scientific Research Viewer
python3 research/memory_inspector_v1/gui/research_viewer_mem.py

# 3. Launch the Session 4 (HearthImmune ML v2) Live GTK 3 Scientific Research Viewer
python3 research/immune_ml_v2/gui/research_viewer_immune.py

# 3. Launch the Session 3 (Scanner v5) Live GTK 3 Scientific Research Viewer
python3 research/scanner_v5/gui/research_viewer_scanner.py

# 3. Launch the Session 2 (v4) Live GTK 3 Scientific Research Viewer
python3 research/hearthshell_v4/gui/research_viewer_v4.py

# 3. Launch the Session 1 (v3) Live GTK 3 Scientific Research Viewer
python3 research/hearthshell_v3/gui/research_viewer.py

# 4. Re-run Session 2 v4 (7 moved-goalpost indicators) + Session 1 v3 (679+10) inside KVM VM
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py exec --timeout 240 --out-dir /tmp/hs_verify \
  --cmd "cd /workspace && sh HearthAV/packaging/build-hearthshell.sh && python3 research/hearthshell_v4/corpus/v4_benchmark_runner.py --output /out/v4.json && python3 research/hearthshell_v3/corpus/benchmark_runner.py --corpus research/hearthshell_v3/corpus/master_corpus.json --mode direct --run-tls-vm --output /out/v3.json"
```
