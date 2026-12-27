# HearthMesh v2 (Session 14) — Scientific Lab Notebook

- **Updated:** 2026-12-27 21:17:33 UTC
- **Status:** `RUNNING`
- **Phase:** Phase 0 · Toolkit Bootup & Literature Review
- **Branch:** `research/hearthmesh-v2` (`main` untouched)
- **VM Lab Runs:** `0`

## 1. KPI Summary

| Metric | Baseline (`M0`) | Current | Target | Unit |
| :--- | :---: | :---: | :---: | :---: |
| Overall v2 Score | — | **—** | 98.00 | % |
| Swarm/Deputy Recall | — | **—** | 98.00 | % |
| Benign-Twin FPR | — | **—** | 0.00 | % |
| Flash-Vanish TTD | — | **—** | 20.00 | ms |
| Idle Wakeups/hr | — | **—** | 360.00 | /hr |
| Ville/Order Validity | — | **—** | 100.00 | % |
| EVSI/DeepProbe Eff | — | **—** | 95.00 | % |
| Cut-Fuse Orch | — | **—** | 100.00 | % |
| Battery/RAM BEEP | — | **—** | 98.00 | % |
| Parity/Fuzz/p99 | — | **—** | 100.00 | % |
| ZREG/PRVS/Build | — | **—** | 100.00 | % |

## 2. Hypotheses Ledger (`H1`–`H14`)

| ID | Cycle | Title | Status | Evidence |
| :--- | :---: | :--- | :---: | :--- |
| `H1` | `S14-C0` | Current live HearthMesh v1 (M0) leaves >= 50% of Proposal v2 threat & battery surface uncovered | **PROPOSED** | — |
| `H2` | `S14-C0` | Naive eager always-on polling EDR (M1) violates battery, wakeup & benign-twin disruption limits | **PROPOSED** | — |
| `H3` | `S14-C0` | Naive unattenuated PID-union + additive bonus fusion (M2) violates Ville validity & causes build-swarm FPs | **PROPOSED** | — |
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

