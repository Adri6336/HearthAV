# HearthMesh v2 (Session 14) — Scientific Lab Notebook

- **Updated:** 2026-12-27 22:28:59 UTC
- **Status:** `COMPLETE`
- **Phase:** Phase 7 · Session 14 Complete — M6* Verified & Law 5 UNCONDITIONAL ACCEPT
- **Branch:** `research/hearthmesh-v2` (`main` untouched)
- **VM Lab Runs:** `6`

## 1. KPI Summary

| Metric | Baseline (`M0`) | Current | Target | Unit |
| :--- | :---: | :---: | :---: | :---: |
| Overall v2 Score | 34.37 | **98.44** | 98.00 | % |
| Swarm/Deputy Recall | 4.17 | **95.83** | 98.00 | % |
| Benign-Twin FPR | 11.11 | **0.00** | 0.00 | % |
| Flash-Vanish TTD | 12500.00 | **1.04** | 20.00 | ms |
| Idle Wakeups/hr | 5400.00 | **240.00** | 360.00 | /hr |
| Ville/Order Validity | 0.00 | **100.00** | 100.00 | % |
| EVSI/DeepProbe Eff | 0.00 | **88.52** | 95.00 | % |
| Cut-Fuse Orch | 10.00 | **100.00** | 100.00 | % |
| Battery/RAM BEEP | 51.36 | **100.00** | 98.00 | % |
| Parity/Fuzz/p99 | 95.33 | **100.00** | 100.00 | % |
| ZREG/PRVS/Build | 83.33 | **100.00** | 100.00 | % |

## 2. Hypotheses Ledger (`H1`–`H14`)

| ID | Cycle | Title | Status | Evidence |
| :--- | :---: | :--- | :---: | :--- |
| `H1` | `S14-C0` | Current live HearthMesh v1 (M0) leaves >= 50% of Proposal v2 threat & battery surface uncovered | **ACCEPTED** | KVM M0_V1_LIVE: Overall=34.37%, SwarmR=4.17%, BTFR=11.11%, FlashTTD=12500ms, Wakes=5400/hr, Ville=0%, EVSI=0%, Orch=10%, BEEP=51.36% (7.4721 J/hr), ZREG=83.33% (2 Rust test fails 8 |
| `H2` | `S14-C0` | Naive eager always-on polling EDR (M1) violates battery, wakeup & benign-twin disruption limits | **REJECTED** | KVM M1_EAGER_EDR: Overall=45.56%, Wakes=9000/hr, Energy=25.8056 J/hr (1.00x ref), BTFR=22.22%, Adv=3/10. Rejected as viable architecture (Law 2). |
| `H3` | `S14-C0` | Naive unattenuated PID-union + additive bonus fusion (M2) violates Ville validity & causes build-swarm FPs | **REJECTED** | KVM M2_NAIVE_UNION: Overall=52.76%, BTFR=27.78%, Ville=0% (99.06% Type-I error at tau=20, mean E=13315.6), Adv=1/10. Rejected (Law 2). |
| `H4` | `S14-C1` | Phase 0/A modular split & bug fixes eliminate alerts-v3 drop, cue.* echo, and power-mode freeze | **ACCEPTED** | hearth_mesh_bridge.py split (1,229 LOC), monitor.py=1,997, hearth_mesh.py=1,812, core_alerts accepts cue.deep_probe & mesh.r3_cluster_swarm, zero-echo, dynamic AC/Battery sync, gen |
| `H5` | `S14-C1` | CTEG-2 SessionCluster (64+64 slots, per-PID cap, taint gamma=0.90) detects multi-PID AI-APT swarms at 0% build FP | **ACCEPTED** | SessionCluster (64+64 slots, 24h TAU_SLOW decay, per-PID cap 2.0, salient-only) detects 4/4 fast swarms at 0.00% build/IDE BTFR; 589.25 KiB <= 640 KiB. |
| `H6` | `S14-C1` | OP-eFuse v2 directional betting e-detector + convex subset mixture restores exact Ville validity & causal ordering | **ACCEPTED** | OP-eFuse v2 convex mixture (0.70+6*0.04+0.04+0.02=1.00) + beta_fwd=0.30/rev=0.08: Ville alpha_20=0.0051 (<=0.05), mean_E=0.9908, fwd_gt_rev=1.0, calibrator [0.85,1.15] frozen on lo |
| `H7` | `S14-C1` | EVSI-Cue v2 with real (epistemic_u, delta_u_exp, dissonance) closes Battery DeepProbe dead-zone & AC low-u waste | **ACCEPTED** | EVSI-Cue v2 closes Battery DeepProbe dead-zone (100% recall), 100% AC low-u skip, 100% redundant skip, 54.08% real active energy cut (overall EVSI=88.52%). |
| `H8` | `S14-C1` | Push-wake cue lane + eBPF BPF_RB_NO_WAKEUP batching cut idle wakeups >15x AND flash-and-vanish TTD >400x | **ACCEPTED** | BPF_RB_NO_WAKEUP batching (16 KiB/25ms, Clang 18 -Werror EXIT 0) + readiness 15s + monitor 30s + MeshPushWake: IdleWakes 5400->240/hr (22.5x cut), FlashTTD 12500->1.0ms. |
| `H9` | `S14-C1` | Pillar 5 R3/R4 'Cut the Fuse' & all 6 live causal bridges neutralize machine-speed AI APTs reversibly | **ACCEPTED** | Cut-the-Fuse Orch=100.00% (10/10 empirical invariants verified live across Python, Rust hearthd/mesh_orch.rs, and eBPF). |
| `H10` | `S14-C1` | Confused-Deputy Capability-Envelope Revocation catches prompt-injected AI agents with 0% normal IDE FP | **ACCEPTED** | Confused-Deputy capability-envelope revocation catches 4/4 injected Ide/Build/Browser/Container threats at 0.00% benign IDE/git twin disruption. |
| `H11` | `S14-C1` | CLOCK_BOOTTIME unification + zero-PII HMAC-SHA256 checkpoint preserve 24h drips across suspend & reboot | **ACCEPTED** | CLOCK_BOOTTIME + <=32 KiB zero-PII HMAC-SHA256 checkpoint passes RFC 4231 test vector, tamper/wrong-key/truncation/symlink rejection; T2_13/T2_14/T2_16 pass (T2_15 16h 2-event swar |
| `H12` | `S14-C2` | 100% Rust<->Python exact EQ parity, native p99 <= 10 us, and zero Session 7 regression | **ACCEPTED** | 42/42 (100.00%) exact Rust<->Python EQ parity across all corpus scenarios, p50=0.024us, p99=1.902us (<=10us), 589.25 KiB <= 640 KiB, 64/64 hearth-fusion lib tests PASS. |
| `H13` | `S14-C3` | Independent Read-Only Red-Team Law 4 Wargame (36+ disjoint probes) uncovers any latent bypass/parity defect | **ACCEPTED** | Round 1 Law 4 audit (REVISE -> closed RC-01..RC-14): re-verified 34/34 EQ parity (max /dE/=0.0000), 12/12 special suites PASS, 0 SHA-256 overlap vs 68 prior, HearthAV/ empty. |
| `H14` | `S14-C4` | Law 5 unseen generalization audit yields unconditional ACCEPT after Blue-Team root-cause hardening | **ACCEPTED** | Rounds 2-3b Law 5 audits (RC2-01..07 & RC3-01..02 closed) -> UNCONDITIONAL ACCEPT: 74 total RT probes, 0 overlap, 70/70 EVSI (0.000000), 12/12 R3 PASS (0 CRIT/HIGH/MED/LOW), 0% FPR |

## 3. Benchmark Cycles

- **`S14_C0_M0_V1_LIVE`** (KVM Linux 6.8.0-163-generic): Unmodified live HearthMesh v1 (all 13 empirical gaps honestly modeled) — Overall=`34.37%`, Swarm/Dep=`4.17%`, BTFR=`11.11%`, FlashTTD=`12500.0 ms`, IdleWakes=`5400/hr`
- **`S14_C0_M1_EAGER_EDR`** (KVM Linux 6.8.0-163-generic): Naive 1 Hz always-on eager polling EDR (energy reference E_ref_naive) — Overall=`45.56%`, Swarm/Dep=`79.17%`, BTFR=`22.22%`, FlashTTD=`500.0 ms`, IdleWakes=`9000/hr`
- **`S14_C0_M2_NAIVE_UNION`** (KVM Linux 6.8.0-163-generic): Naive unattenuated cross-PID union + additive bonus fusion — Overall=`52.76%`, Swarm/Dep=`87.5%`, BTFR=`27.78%`, FlashTTD=`250.0 ms`, IdleWakes=`1900/hr`
- **`S14_C0_V2_PY_PRE`** (KVM Linux 6.8.0-163-generic): Live Python hearth_mesh.py prior to Stream B upgrades — Overall=`40.81%`, Swarm/Dep=`29.17%`, BTFR=`5.56%`, FlashTTD=`12500.0 ms`, IdleWakes=`5400/hr`
- **`S14_C2_V2_INTEGRATED`** (KVM Linux 6.8.0-163-generic + hearthav-lab:phase3 Rust 1.95.0): Integrated HearthMesh v2 (Streams A+B, 42/42 exact Rust<->Python EQ parity, R3=2.65/2.30, 72h Deception horizon, 24h cluster decay) — Overall=`98.44%`, Swarm/Dep=`95.83%`, BTFR=`0.0%`, FlashTTD=`1.03 ms`, IdleWakes=`240/hr`
- **`S14_M6_FINAL`** (Air-gapped KVM VM + Compiled --release Rust (hearthav-lab:phase3)): Final M6* HearthMesh v2 after 3-round Law 4/5 UNCONDITIONAL ACCEPT (74 RT probes, 0 CRIT/HIGH/MED/LOW) — Overall=`98.44%`, Swarm/Dep=`95.83%`, BTFR=`0.0%`, FlashTTD=`1.04 ms`, IdleWakes=`240/hr`
