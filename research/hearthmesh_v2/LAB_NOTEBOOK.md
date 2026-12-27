# HearthMesh v2 (Session 14) — Scientific Lab Notebook

- **Updated:** 2026-12-27 21:23:31 UTC
- **Status:** `RUNNING`
- **Phase:** Phase 2 · Parallel Engineering Streams A (Rust/eBPF/hearthd) & B (Python/Desktop/Shipping)
- **Branch:** `research/hearthmesh-v2` (`main` untouched)
- **VM Lab Runs:** `4`

## 1. KPI Summary

| Metric | Baseline (`M0`) | Current | Target | Unit |
| :--- | :---: | :---: | :---: | :---: |
| Overall v2 Score | 34.37 | **34.37** | 98.00 | % |
| Swarm/Deputy Recall | 4.17 | **4.17** | 98.00 | % |
| Benign-Twin FPR | 11.11 | **11.11** | 0.00 | % |
| Flash-Vanish TTD | 12500.00 | **12500.00** | 20.00 | ms |
| Idle Wakeups/hr | 5400.00 | **5400.00** | 360.00 | /hr |
| Ville/Order Validity | 0.00 | **0.00** | 100.00 | % |
| EVSI/DeepProbe Eff | 0.00 | **0.00** | 95.00 | % |
| Cut-Fuse Orch | 10.00 | **10.00** | 100.00 | % |
| Battery/RAM BEEP | 51.36 | **51.36** | 98.00 | % |
| Parity/Fuzz/p99 | 95.33 | **95.33** | 100.00 | % |
| ZREG/PRVS/Build | 83.33 | **83.33** | 100.00 | % |

## 2. Hypotheses Ledger (`H1`–`H14`)

| ID | Cycle | Title | Status | Evidence |
| :--- | :---: | :--- | :---: | :--- |
| `H1` | `S14-C0` | Current live HearthMesh v1 (M0) leaves >= 50% of Proposal v2 threat & battery surface uncovered | **ACCEPTED** | KVM M0_V1_LIVE: Overall=34.37%, SwarmR=4.17%, BTFR=11.11%, FlashTTD=12500ms, Wakes=5400/hr, Ville=0%, EVSI=0%, Orch=10%, BEEP=51.36% (7.4721 J/hr), ZREG=83.33% (2 Rust test fails 8 |
| `H2` | `S14-C0` | Naive eager always-on polling EDR (M1) violates battery, wakeup & benign-twin disruption limits | **REJECTED** | KVM M1_EAGER_EDR: Overall=45.56%, Wakes=9000/hr, Energy=25.8056 J/hr (1.00x ref), BTFR=22.22%, Adv=3/10. Rejected as viable architecture (Law 2). |
| `H3` | `S14-C0` | Naive unattenuated PID-union + additive bonus fusion (M2) violates Ville validity & causes build-swarm FPs | **REJECTED** | KVM M2_NAIVE_UNION: Overall=52.76%, BTFR=27.78%, Ville=0% (99.06% Type-I error at tau=20, mean E=13315.6), Adv=1/10. Rejected (Law 2). |
| `H4` | `S14-C1` | Phase 0/A modular split & bug fixes eliminate alerts-v3 drop, cue.* echo, and power-mode freeze | **PROPOSED** | — |
| `H5` | `S14-C1` | CTEG-2 SessionCluster (64+64 slots, per-PID cap, taint gamma=0.90) detects multi-PID AI-APT swarms at 0% build FP | **PROPOSED** | — |
| `H6` | `S14-C1` | OP-eFuse v2 directional betting e-detector + convex subset mixture restores exact Ville validity & causal ordering | **PROPOSED** | — |
| `H7` | `S14-C1` | EVSI-Cue v2 with real (epistemic_u, delta_u_exp, dissonance) closes Battery DeepProbe dead-zone & AC low-u waste | **PROPOSED** | — |
| `H8` | `S14-C1` | Push-wake cue lane + eBPF BPF_RB_NO_WAKEUP batching cut idle wakeups >15x AND flash-and-vanish TTD >400x | **PROPOSED** | — |
| `H9` | `S14-C1` | Pillar 5 R3/R4 'Cut the Fuse' & all 6 live causal bridges neutralize machine-speed AI APTs reversibly | **PROPOSED** | — |
| `H10` | `S14-C1` | Confused-Deputy Capability-Envelope Revocation catches prompt-injected AI agents with 0% normal IDE FP | **PROPOSED** | — |
| `H11` | `S14-C1` | CLOCK_BOOTTIME unification + zero-PII HMAC-SHA256 checkpoint preserve 24h drips across suspend & reboot | **PROPOSED** | — |
| `H12` | `S14-C2` | 100% Rust<->Python exact EQ parity, native p99 <= 10 us, and zero Session 7 regression | **PROPOSED** | — |
| `H13` | `S14-C3` | Independent Read-Only Red-Team Law 4 Wargame (36+ disjoint probes) uncovers any latent bypass/parity defect | **PROPOSED** | — |
| `H14` | `S14-C4` | Law 5 unseen generalization audit yields unconditional ACCEPT after Blue-Team root-cause hardening | **PROPOSED** | — |

## 3. Benchmark Cycles

- **`S14_C0_M0_V1_LIVE`** (KVM Linux 6.8.0-163-generic): Unmodified live HearthMesh v1 (all 13 empirical gaps honestly modeled) — Overall=`34.37%`, Swarm/Dep=`4.17%`, BTFR=`11.11%`, FlashTTD=`12500.0 ms`, IdleWakes=`5400/hr`
- **`S14_C0_M1_EAGER_EDR`** (KVM Linux 6.8.0-163-generic): Naive 1 Hz always-on eager polling EDR (energy reference E_ref_naive) — Overall=`45.56%`, Swarm/Dep=`79.17%`, BTFR=`22.22%`, FlashTTD=`500.0 ms`, IdleWakes=`9000/hr`
- **`S14_C0_M2_NAIVE_UNION`** (KVM Linux 6.8.0-163-generic): Naive unattenuated cross-PID union + additive bonus fusion — Overall=`52.76%`, Swarm/Dep=`87.5%`, BTFR=`27.78%`, FlashTTD=`250.0 ms`, IdleWakes=`1900/hr`
- **`S14_C0_V2_PY_PRE`** (KVM Linux 6.8.0-163-generic): Live Python hearth_mesh.py prior to Stream B upgrades — Overall=`40.81%`, Swarm/Dep=`29.17%`, BTFR=`5.56%`, FlashTTD=`12500.0 ms`, IdleWakes=`5400/hr`
