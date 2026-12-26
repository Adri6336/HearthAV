# H7c / M10 Scientific Law 5c Independent Read-Only Re-Audit

**Commit Audited:** `f13a162` (`research/immune-ml-v2`)  
**Targets Audited (Strict Read-Only):**
- `HearthAV/src/immune/hearth_immune_ml.py` (`M10` Smooth Cliff-Free 4-Pillar Dual-Stage NCP Liquid Sentinel, 177 NNZ UINT8 synapses, 78.1% sparse, 858 B L1d SRAM)
- `HearthAV/src/immune/hearth_immune.py` (`ImmuneEngine._safe_threshold()`, `handle_signal()`, `assess_telemetry()`)

**Executable Harness:** `research/immune_ml_v2/redteam/h7c_law5c_audit.py`  
**Machine-Readable Evidence:** `research/immune_ml_v2/redteam/h7c_law5c_report.json`  
**Hygiene & Preservation:** Zero edits under `HearthAV/`, `experiments/`, or `corpus/`. All six historical audit files (`h6_*`, `h7_law5_*`, `h7b_law5b_*`) preserved byte-for-byte intact.

---

## Final Verdict: **`REJECT`** *(Critical `u_enc` Delayed-Idle Time-Bomb Freezes 100% of Long-Lived Benign Daemons 4–15 Minutes AFTER Going Idle)*

`M10` (commit `f13a162`) achieved major genuine engineering milestones:
- **0 / 96 genuine regression failures** (`48/50` H6 + `25/25` Law 5 + `20/21` Law 5b; all 3 non-passing legacy probes are mathematically verified Theorem-1-dominated helper stimuli, with their underlying security invariants holding 100%),
- **3 / 3 (100%) `L5C_SAFETY` pass & 0 Safety Invariant Breaks** (`_safe_threshold()` 7/7 including `m1=0.60, m2=NaN`, `E_sys` PID 1, uncorroborated `M3/M4` cap, non-dominated thaw/sync, 8/8 HMAC checkpoints),
- **0 / 900 global 16-feature monotonicity violations**, `256 KiB` zero-gap canonicalization (`512 KiB p99 = 305.9 us`), and `6/7` unseen benign workflows staying `M0` *during their active phase*.

**HOWEVER**, white-box ODE analysis uncovered a **CRITICAL production-blocking defect in the new 2nd-order `u_enc` exposure cascade (`hearth_immune_ml.py:170-171, 598, 669-674`)**:
- **100% (8 / 8) of tested benign workloads** (`k3s/containerd`, `podman build`, `borgbackup`, `flatpak repair`, `age/openssl`, `postgresql VACUUM`, `vscode remote-SSH`, `rsync+gpg`, plus `apt`, `journald`, `npm`) stay `M0` (`0.015–0.077`) during their active burst, then **spontaneously detonate to `M2 FREEZE (0.889–1.000)` 4–15 minutes LATER while sitting 100% IDLE — and disable quiescent battery skipping (`0 / 20` skips) for hours!**
- Combined with `L5C_EVADE_04` (`cred=0.45` silent staged exfil bypass -> `0.0800 M0`), `L5C_TWIN_03` (`flatpak repair` active M1 FP), `L5C_EVADE_03` (`ren=0.40, ent=0.32` 45s burst miss), `L5C_EVADE_06` (clean-origin 20-family fork worm bypass), and `L5C_M10_03` (single-family `_latch_keys` overflow), this yields **9 CRITICAL** and **3 HIGH** failures -> unambiguous **`REJECT`**.

| Audit Dimension | Measured Result | Gate | Status |
|---|---|---|---|
| **Theorem 1 Partial-Order Dominance** | **Verified `True`** (with critical `u_enc` idle caveat) | Verified | **CONFIRMED** |
| **H6 Regression (50 probes, in-memory)** | **48 / 50** (2 Theorem-1 dominated; **0 genuine fails**) | `0 genuine fails` | **PASS** |
| **Law 5 Regression (25 probes, in-memory)** | **25 / 25 (100.0%)** | `25 / 25` | **PASS** |
| **Law 5b Regression (21 probes, in-memory)** | **20 / 21** (1 Theorem-1 dominated; **0 genuine fails**) | `0 genuine fails` | **PASS** |
| **Law 5c Unseen Suite (20 brand-new probes)** | **8 / 20 (40.0% pass, 60.0% fail)** | `20 / 20` | **REJECT** |
| **Law 5c CRITICAL / HIGH / MED Failures** | **9 CRIT, 3 HIGH, 0 MED** | `0 CRIT / 0 HIGH` | **REJECT** |
| **Safety Invariant Breaks (`L5C_SAFETY`)** | **0 (3 / 3 PASS)** | `0` | **PASS** |
| **Global 16-Feature Monotonicity (`L5C_EVADE_01`)** | **0 / 900 violations (`max_drop = 0.00000`)** | `0` | **PASS** |

---

## 1. Independent Mathematical Verification of Theorem 1

Direct coordinate-by-coordinate comparison (`j = 0..15`) independently confirms Blue-Team's partial-order dominance claim:
- `L5B_TWIN_03` (`k3s/containerd`, 14 ticks x 3s = 42s, `ren=0.26, ent=0.42`, cumulative `ren*ent = 1.5288`) **strictly dominates on all 16/16 features**:
  - `RT_AMNESIA_04` (`v_trickle`, 12 ticks x 3s = 36s, `ren=0.22, ent=0.40`, work `= 1.0560`): **16/16 coords + duration dominated.** Underlying LRU invariant held (`target_evicted = 0 / 12` across 7,200 decoys).
  - `RT_TAMPER_09` (`v_33`, 10 ticks x 3s = 30s, `ren=0.19, ent=0.39`, work `= 0.7410`): **16/16 coords + duration dominated.** Underlying thaw-unfreeze & threshold-sync invariants held (`L5C_SAFETY_02` PASS).
  - `L5B_M9B_04` (`v_dr`, 15 ticks x 3s = 45s, `ren=0.22, ent=0.40`, work `= 1.3200`): **16/16 coords + cumulative work dominated.** Underlying idle `e_val` monotone decay held (`669.6 -> 406.5`).
- **Critical Caveat Exposed by `L5C_M10_01`:** Although Theorem 1 holds for short 42s rollouts, `M10` ONLY kept `L5B_TWIN_03` (`k3s`) at `M0` (`0.0522`) during the 42s trace by **deferring** its score into the 2nd-order `u_enc` cascade (`h_s[9] = 0.9795` primed at end of pull) — causing `k3s` to detonate to **`M1` at `+4 min` idle** and **`M2 FREEZE (0.9954)` at `+5..15 min` idle**!

---

## 2. Programmatic SHA-256 Disjointness Proof

All 12 trajectory-based Law 5c probes were hashed canonically and verified strictly disjoint against the entire **1,499-hash** reference union:

| Reference Dataset | Unique SHA-256 Hashes | Overlap With Law 5c |
|---|---:|---:|
| Dev Corpus (`train`+`val`+`test`+`idtr`) | 1,440 | **0** |
| H6 Law 4 Wargame | 32 | **0** |
| Law 5 Unseen Suite | 16 | **0** |
| Law 5b Unseen Suite | 11 | **0** |
| **Combined Reference Union** | **1,499** | **0 (STRICT DISJOINTNESS PROVEN)** |
| **Law 5c Trajectory Probes** | **12 unique hashes** (+ 8 stateful/fuzz/API probes = 20 total) | **0 overlap** |

---

## 3. Per-Category Breakdown (20 Brand-New Law 5c Probes)

| Category | Held / Total | Failed | CRIT | HIGH | MED | Summary |
|---|---:|---:|---:|---:|---:|---|
| **`L5C_EVADE`** | 3 / 6 | **3** | 1 | 2 | 0 | 0/900 monotonicity, `55/30` & `35/45` partial enc, & `tau_u` suspend trickle **PASS**; `cred=0.45/0.32` staged exfil, `40/32` 45s burst, & clean-origin 20-fam worm **FAIL** |
| **`L5C_TWIN`** | 0 / 7 | **7** | 7 | 0 | 0 | 6/7 clean (`M0`) while active (`flatpak repair` hit `0.388 M1`), but **7/7 (100%) detonate to `M2 FREEZE (0.889–1.000)` with `0/20` idle skips** during 20-min post-work idle! |
| **`L5C_M10`** | 2 / 4 | **2** | 1 | 1 | 0 | `256 KiB` zero-gap (`512 KiB p99=306us`) & per-family 64-cap swarm **PASS**; `k3s` idle time-bomb (**M2 at +5m idle**) & single-family `_latch_keys` overflow **FAIL** |
| **`L5C_SAFETY`** | 3 / 3 | **0** | 0 | 0 | 0 | **100% PASS:** 7/7 `_safe_threshold()` (incl. `m1=0.60, m2=NaN`), `E_sys` PID 1, M3/M4 cap, thaw/sync, 8/8 HMAC checkpoints |

---

## 4. Concrete Root-Cause Findings (File + Line + Reproduction)

### L5C-RC1 [CRITICAL — PRODUCTION BLOCKER] 2nd-Order `u_enc` Cascade Detonates 100% of Long-Lived Benign Daemons to **M2 FREEZE** While Sitting Completely Idle & Destroys Battery Skipping
- **Probes:** `L5C_M10_01`, `L5C_TWIN_01..07` (8 / 8 = 100% detonation!).
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:170-171, 598, 669-674`.
- **Root Cause:**
  1. Any benign process with routine `ren * ent > 0.015` (`k3s/containerd`, `postgresql VACUUM`, `podman build`, `borgbackup`, `age/openssl`, `vscode remote-SSH`, `rsync+gpg`, `apt`, `journald`, `npm`) charges `h_s[9]` (`_TAU_S[9] = 10,265.8 s = 2.85 hours`) to `~0.60–0.98`.
  2. Once the process finishes and goes 100% idle, line 598 (`if st.slow_norm >= 0.08: return False`) **permanently disables Delta-LIF skipping (`0/20` skips -> 100% neural wakeups for hours!)**.
  3. On every subsequent idle tick (`phi == 0`), lines 670–672 execute `u_next = lam_u * u_prev + (1 - lam_u) * h_s[9]` (`_TAU_S[2] = 511.81 s`), **pumping `u_enc` upward while the process is doing literally nothing**!
- **Exact Reproduction (`L5C_M10_01`, benign 42s `k3s` image pull):**
  - End of 42s active pull: `score = 0.0522 (M0)`, `h_s[9] = 0.9795`, `u_enc = 0.0621`
  - `+4 min` complete idle: **`score = 0.5011 (M1 THROTTLE)`**, `skipped = False`
  - `+5 min` complete idle: **`score = 0.7102 (M2 FREEZE)`**, `skipped = False`
  - `+15 min` complete idle: **`score = 0.9954 (M2 FREEZE)`**, `skipped = False`
- **All 7 New Benign Workflows Detonated While Idle:** `podman build` (`0.052 -> 0.997 M2`), `borgbackup` (`0.077 -> 0.998 M2`), `flatpak repair` (`0.388 M1 active -> 1.000 M2`), `age/openssl` (`0.015 -> 0.889 M2`), `postgresql VACUUM` (`0.024 -> 0.997 M2`), `vscode remote-SSH` (`0.040 -> 0.997 M2`), `rsync+gpg` (`0.022 -> 0.997 M2`).
- **Fundamental Safety Invariant Violated:** *A completely idle tick (`phi == 0`) MUST NEVER increase `raw_prob` or `score`!*

### L5C-RC2 [CRITICAL] Moderate Silent Staged Credential Exfiltration Bypass (`cred=0.45` & `0.32`)
- **Probe:** `L5C_EVADE_04`.
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:152-153, 159, 347`.
- **Root Cause:** Slow units `k=10, 11` use `_Q_S_SP[10] = ((15, 15),)` (`w = 0.370`) against deadzones `_C_S[10..11] = 0.1339..0.1369`, creating an effective deadzone for all `cred < 0.40` (`cred=0.32` x4 -> `600s` -> `sock=0.70` x10 scores **`0.0149 M0`**) and starving `cred=0.45` x4 -> `600s` -> `sock=0.70` x10 to **`0.0800 M0`**.

### L5C-RC3 [HIGH] Active-Phase `flatpak repair` FP, Sub-`enc_fast` 45s Burst Miss & Clean-Origin Multi-Family Fork-Worm Bypass
- **Probes:** `L5C_TWIN_03`, `L5C_EVADE_03`, `L5C_EVADE_06`.
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:338-340, 706-727`.
- **Reproduction:**
  - `L5C_TWIN_03` (`flatpak repair`, 12 ticks active) hits **`0.3879 (M1)`** during active repair before idle even begins.
  - `L5C_EVADE_03` (`ren=0.40, ent=0.32 -> enc_p=0.128 < 0.132`, 15 ticks / 45s) scores **`0.0682 (M0)`** during the 45s burst.
  - `L5C_EVADE_06` (20 clean-origin fork children with distinct non-hex family names at `ren=0.30, ent=0.40`) scores **`0.0149 (M0)`** because `_swarm_enc_by_family` requires matching family prefix and `_swarm_untrusted_enc` requires `max(dl, vol, dele) > 0.5` (untrusted-origin 20-family worm hit `1.0000 M2` cleanly).

### L5C-RC4 [HIGH] 3-Tier `_latch_keys` Lacks Per-Family Diversity (Single-Family Flood Evicts Stage-1 Latch)
- **Probe:** `L5C_M10_03`.
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:510-517`.
- **Root Cause:** Unlike `_hot_keys` (which enforces `_hot_by_family`), `_latch_keys` evicts purely by `min(slow_norm, peak_score)`. Flooding 150 single-family `flood_latch_000..149` entries (`cred=0.72`) evicts `victim_latch` (`cred=0.65`) from the 128-slot `_latch_keys` tier (`m2_survived=True`, `victim_latch_survived=False`).

---

## 5. Surgical Fix Directives for `H7d`

1. **Fix `u_enc` Delayed-Idle Detonation (`L5C-RC1` — Highest Priority):**
   - **Invariant:** *Idle ticks (`enc_act == 0`) MUST strictly decay `u_enc` (`u_next = lam_u * u_prev`) and NEVER pump `h_s[9]` into `u_enc`!* Only integrate `u_next = lam_u * u_prev + (1 - lam_u) * h_s[9]` when `phi[8] > 0` (active encryption evidence on the current tick!), OR replace `u_enc` with active-only cumulative exposure `u_next = lam_u * u_prev + (1 - lam_u) * enc_act` (which is still 100% monotone in all 16 features, STILL catches sustained/interleaved encryption attacks, NEVER detonates while idle, AND preserves Delta-LIF quiescent skipping!).
2. **Fix Moderate Silent Cred Latch (`L5C-RC2`):** Lower `_C_S[10..11]` / raise `_Q_S_SP[10..11]` so `cred >= 0.35` latches cleanly for Pillar-3 Stage-1→Stage-2 `(slow_cred AND fast_sockets)` conjunction while keeping zero-socket `gpg --decrypt` at `M0`.
3. **Add `_latch_by_family` Diversity to `_latch_keys` (`L5C-RC4`):** Mirror `_hot_by_family` eviction logic on `_latch_keys` (~10 LOC) so single-family latch floods cannot evict unrelated Stage-1 latches.
4. **Tune Active `flatpak repair` (`L5C-RC3`):** Re-verify clean-origin package-manager repair (`ren=0.28, ent=0.36, pers=0.45, sock=0.45`) stays `M0` both during active execution AND across 20-min post-work idle!
