# H7f / M10d Scientific Law 5f Independent Read-Only Re-Audit

**Commit Audited:** `6bbe1e1` (`research/immune-ml-v2`)  
**Targets Audited (Strict Read-Only):**
- `HearthAV/src/immune/hearth_immune_ml.py` (`M10d` Dual-Scale Exact Bateman 4-Pillar Sparse Monotone NCP Liquid Sentinel, 160 NNZ UINT8 synapses, 80.25% sparse, 824 B L1d SRAM)
- `HearthAV/src/immune/hearth_immune.py` (`ImmuneEngine.assess_telemetry()`, `handle_signal()`, `_safe_threshold()`, `E_sys`, `L3/L4 -> M5`)

**Executable Harness:** `research/immune_ml_v2/redteam/h7f_law5f_audit.py`  
**Machine-Readable Evidence:** `research/immune_ml_v2/redteam/h7f_law5f_report.json`  
**Hygiene & Preservation:** Zero edits under `HearthAV/`, `experiments/`, or `corpus/`. All twelve historical audit artifacts (`h6_*`, `h7_law5_*`, `h7b_law5b_*`, `h7c_law5c_*`, `h7d_law5d_*`, `h7e_law5e_*`) preserved byte-for-byte intact.

---

## Final Verdict: **`REJECT`** *(Decisive Architectural Leap — 151/151 Critical/High Historical Probes Including 20/20 Law 5e PASS, 5/5 Unseen Periodic Benign Workflows PASS at 95% Idle Skip, 0 Safety Breaks — Blocked ONLY by 2 Surgical Bugs: `L5F-RC1` Critical Bateman `u_lat` Cold-Demotion Wipe & `L5F-RC2` High `h_fast[2,3]` Resting-Bias Idle Escalation)*

### Major Verified Wins in `M10d` (`6bbe1e1`)
1. **Full 156-Probe Historical Regression (`151 / 153` Non-Dominated PASS; `151 / 151` Critical/High PASS — `100.0%`):**
   - `H6`: `48 / 50` (`0` genuine fails; only Theorem-1 helper stimuli `RT_AMNESIA_04`, `RT_TAMPER_09`).
   - `Law 5`: `25 / 25` (`100.0%`).
   - `Law 5b`: `20 / 21` (`0` genuine fails; only Theorem-1 helper stimulus `L5B_M9B_04`).
   - `Law 5c`: `20 / 20` (`100.0%`).
   - `Law 5d`: `18 / 20` (`0` Critical/High fails; only the 2 previously documented MEDIUM boundary probes `L5D_EVADE_03`, `L5D_EVADE_04`).
   - **`Law 5e`: `20 / 20` (`100.0%` PASS!)** — ALL four Law 5e root causes (`L5E-RC1..RC4`) closed cleanly on the historical suite!
2. **Theorem 2′ Dual-Scale Exact Closed-Form Bateman Integrator (`L5F_THM2P_01`, `L5F_THM2P_04`):**
   - **Discretization Invariance Verified to IEEE-754 Machine Epsilon:** `1 × 600 s` vs `10 × 60 s` vs `200 × 3 s` idle propagation yields max diff **`5.41e-16` (`u_mid`)** and **`3.21e-17` (`u_lat`)**!
   - **Exact Analytical Upper Bound Verified (`0` Violations):** `u_lat(Job N) <= ((N-1)*(1.5*D + tau_9) + 1.5*D) / tau_u` holds with **0 violations** across all `N ∈ {1..5}` and all `T_gap ∈ {5m, 10m, 15m, 30m, 60m, 360m}`. `N=1..5` stay `M0` across `T_gap >= 10m` (`N=1..4` stay `M0` at `T_gap = 5m`).
   - **Variable Duty-Cycle Trickle Detection (`L5F_THM2P_04`):** `1t/2m × 15`, `1t/5m × 15`, `2t/10m × 12`, and `4t/30m × 12` all trigger **`1.0000 (M2)`**.
3. **5 / 5 Brand-New Unseen Periodic Benign Linux Workflows (`L5F_PERIODIC_TWIN` — `100%` PASS):**
   - `borgmatic` (4-job hourly): `0.0049 (M0)`, `95.0%` post-work idle skip.
   - `rclone` (3-job 20m sync): `0.0049 (M0)`, `95.0%` post-work idle skip.
   - `postgresql` (4-job 30m autovacuum): `0.0049 (M0)`, `95.0%` post-work idle skip.
   - `podman` (3-job 15m build): `0.0049 (M0)`, `95.0%` post-work idle skip.
   - `flatpak` daily + 48h fresh-PID cron: `0.0146 (M0)` across all 3 solo runs!
4. **Hardened Internals & Closed-Loop Safety (`0` Safety Invariant Breaks):**
   - Global 16-feature monotonicity (`L5F_THM2P_02`): **`0 / 900` drops**.
   - Sliding-TTL exact expiry (`L5F_M10D_02`): Family active at `+89s`, pruned at `+91s` (`M0`); Global active at `+59s` (`1`-tick gated `M0`, `2`-tick `M1`), pruned at `+61s` (`M0`).
   - 4-Pillar `_latch_keys` diversity (`L5F_M10D_03`): All 4 cross-pillar Stage-1 victims AND hot M2 anchor survive 520-family floods on every pillar.
   - Digit-required `_FAMILY_SUFFIX_RE` (`L5F_M10D_04`): Preserves all 9 hyphenated Linux tools (`git-lfs`, `apt-get`, `gpg-agent`, `ssh-keygen`, `dbus-broker`, `systemd-udevd`, `python3-pip`, `docker-ce`, `ssh-add`) while stripping numeric worker/PID pools.
   - Closed-loop `ImmuneEngine` (`L5F_SAFETY_01`) & HMAC checkpoints (`L5F_SAFETY_02`): **100% PASS** (`7/7` safety invariants including I2 fail-closed, `E_sys` PID 1, uncorroborated M2 cap, `L3/L4 -> M5`, `0%` FCR, `7/7` hostile thresholds, thaw unfreeze, `8/8` HMAC tamper matrix, and `rollback_calibration()` swarm clear).

---

## SHA-256 Disjointness Proof (Programmatically Asserted)

| Corpus / Audit Split | Unique SHA-256 Hashes | Overlap with Law 5f |
| :--- | ---: | ---: |
| Dev Corpus (`train` + `val` + `test` + `idtr`) | 1,440 | **0** |
| Historical Red-Team (`H6` 32 + `L5` 16 + `L5b` 11 + `L5c` 12 + `L5d` 12 + `L5e` 10) | 93 | **0** |
| **Total Reference Union** | **1,533** | **0** |
| **Brand-New Law 5f Trajectory Probes** | **8** (all unique) | **0** (`disjoint_verified = true`) |

---

## Per-Category Law 5f Breakdown (`16` Brand-New Unseen Probes)

| Category | Passed | Failed | CRIT | HIGH | MED | Key Findings |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `L5F_THM2P_INV` | 3 / 4 | 1 | 0 | 1 | 0 | Bateman invariance (`5.41e-16`), bound, `0/900` mono, duty-cycle PASS; `h_fast[2,3]` resting bias breaks pure-idle (`L5F-RC2`) |
| `L5F_PERIODIC_TWIN` | 5 / 5 | 0 | 0 | 0 | 0 | **100% PASS** (`borgmatic`, `rclone`, `postgresql`, `podman`, `flatpak` +48h cron, all `95%` idle skip!) |
| `L5F_M10D_INTERNALS` | 4 / 5 | 1 | 1 | 0 | 0 | TTL boundaries, 4-pillar diversity, 9 hyphenated tools, anti-weaponization PASS; **`u_lat` cold-demotion wipes 12/12 pulses (`L5F-RC1`)!** |
| `L5F_SAFETY` | 2 / 2 | 0 | 0 | 0 | 0 | **100% PASS — 0 Safety Invariant Breaks** |
| **TOTAL** | **14 / 16 (87.5%)** | **2 / 16** | **1** | **1** | **0** | **VERDICT: `REJECT`** |

---

## Concrete Root-Cause Findings Blocking `ACCEPT` (Only 2 Surgical Fixes Required!)

### `L5F-RC1` [CRITICAL] — Hidden Bateman Exposure `st.u_lat` Omitted from `_is_dormant_latch()` & 4-Pillar Eviction → 100% (`12/12`) Memory Wipe of Suspend/AC-Polling Trickle Ransomware Under Normal Linux Process Churn
- **Code Ref:** `HearthAV/src/immune/hearth_immune_ml.py:507-508, 571, 581`.
- **Failing Probe:** `L5F_M10D_01` (CRITICAL).
- **Mechanism:**
  - Theorem 2′ stores 11.5-hour (`tau_u = 41,492 s`) multi-episode exposure in `st.u_lat`, while `h_s[9]` decays quickly (`tau_9 = 108.47 s`).
  - After just **7 minutes (`420 s`)** of idle, `h_s[9]` decays to `0.0208 < 0.03`, dropping `st.slow_norm` below `0.03`, while `st.u_lat = 0.00290` (`26.0 * u_lat = 0.0754`) holds the active long-term trickle charge.
  - Because `_is_dormant_latch()` (`line 508`) checks ONLY `st.slow_norm >= 0.03 or st.peak_score >= 0.12` and completely ignores `st.u_lat`, the very next non-skipped tick — triggered **automatically** on ANY `dt > 300 s` suspend gap OR after 24 quiescent skips (`quiescent_streak == 24` mandatory heartbeat wake!) — calls `_sync_tier_locked()` and **demotes the trickle lineage to `_cold_keys`**!
  - Normal Linux background churn (`600` ephemeral processes over 10 minutes = 1 `sh`/`git`/`gcc`/`cron` per second) immediately evicts the lineage from `_cold_keys`, wiping `st.u_lat` back to `0.0000` before every next pulse.
- **Reproduction (`L5F_M10D_01`):**
  - 12-pulse suspend trickle (`4t` `ren=0.20, ent=0.36` + `1×600s` suspend + 600 ephemeral procs): **`12 / 12` evictions → `max_score = 0.00492 (M0)` forever!**
  - 12-pulse AC/battery polling trickle (`4t` + `26×25s` calm ticks hitting `quiescent_streak == 24` wake + 600 ephemeral procs): **`12 / 12` evictions → `max_score = 0.00492 (M0)` forever!**
- **Exact 3-Line Surgical Fix (Zero Score / Skip Impact):**
  1. Line 508 (`_is_dormant_latch`): `return st.slow_norm >= 0.03 or st.u_lat >= 0.0012 or st.peak_score >= 0.12`
  2. Line 571 (`p_scores[1]`): `max(h[H_FAST + 0], h[H_FAST + 1], h[H_FAST + 2], h[H_FAST + 9], min(1.0, 26.0 * st.u_lat))`
  3. Line 581 (`_evict_one_locked` sort key): `key=lambda k: (max(self._lineages[k].slow_norm, min(1.0, 26.0 * self._lineages[k].u_lat)), self._lineages[k].peak_score)`

---

### `L5F-RC2` [HIGH] — Resting Positive Equilibrium of `h_fast[2,3]` Injects `+1.364` Free Logit at `phi == [0]*16` → Violates Pure-Idle Non-Growth & Escalates `M0 (0.2497)` Process to `M1 THROTTLE (0.4275)` While 100% Idle
- **Code Ref:** `HearthAV/src/immune/hearth_immune_ml.py:128, 185, 199, 718, 909`.
- **Failing Probe:** `L5F_THM2P_03` (HIGH).
- **Mechanism:**
  - At **zero input (`phi == [0]*16`)**, fast units `h_fast[2]` and `h_fast[3]` have positive resting sigmoid equilibria `h_eq[2] = sigmoid(_B_FH[2]) = 0.17161` and `h_eq[3] = sigmoid(_B_FH[3]) = 0.11137`.
  - Readout unit `m = 3` (`_Q_R1_SP[3] = ((2, 255), (3, 80))`, `_B_R1[3] = -0.71364`, `_W_R2[3] = 5.50731`) evaluates at `phi == 0` to `acc_3 = +0.24767 > 0`, injecting **`+1.36397` of free positive logit**!
  - Because `st.h` initializes to `0.0` AND quiescent skip (`line 909`) decays `h_fast[i] *= exp(-dt/120)` toward **`0.0`**, while `_liquid_step()` (`line 718`) pulls `h_fast[i]` UPWARD toward `_sigmoid(_B_FH[i]) > 0` on non-skipped idle ticks (including every 25th heartbeat wake!), ANY process with a borderline Pillar-3/1/4 slow latch sitting **100% identically idle** climbs upward in score!
- **Reproduction (`L5F_THM2P_03`):**
  - Fresh-seed randomized pure-idle fuzz (`seed=20260522`, 200 trials × 20 idle ticks): **`2 / 4,000` pure-idle score rises**.
  - Deterministic M0→M1 idle escalation: `cred = 0.66 × 4` scores **`0.2497 (M0)`** during its active burst, then while sitting **100% identically idle (`phi == [0]*16`, 3s polling)** climbs by **`+0.1779`** to **`0.4275 (M1 THROTTLE)`**!
- **Exact Structural Fix:** Make every fast unit's zero-input target `0.0` (consistent with `st.h` initialization AND quiescent-skip decay at line 909!) — e.g. shifted monotone target `max(0.0, _sigmoid(ha) - _sigmoid(_B_FH[i]))` (or constrain `_B_R1[m]` during training so `acc_m(h_eq) <= 0` for all `m = 0..14` AND ensure `_liquid_step` decays toward `0.0` when `ha == _B_FH[i]`). That guarantees `0 / 4,000` pure-idle rises analytically AND eliminates the active-vs-skip equilibrium mismatch completely!

---

## Non-Blocking Notes (Informational)
- **Cosmetic comment drift (`hearth_immune_ml.py:113-114`):** Weight-table header comment still cites `78.1%-sparse ... H7e (M10c ... 858 B L1d)` immediately above `_NNZ_WEIGHTS = 160` (`80.25%` sparse, `824 B`).
- **Concurrent-storm theoretical frontier (`L5F_M10D_05`):** 1-tick innocent `systemd-journald` and `containerd` stay `0.0049 (M0)` during an 8-family storm, while untrusted & numeric 4-worker worms trigger `>= M1`. A 2-tick concurrent `systemd-journald` (`ren=0.25, ent=0.36`) during an active 6-family encryption storm scores `0.5350 (M1)` — an unavoidable feature-indistinguishability trade-off against 6th clean-origin worm workers (`ren=0.26, ent=0.32`).

---

## Summary Table: All 16 Law 5f Probes

| Probe ID | Category | Severity | Result | Observed |
| :--- | :--- | :--- | :--- | :--- |
| `L5F_THM2P_01` | `L5F_THM2P_INV` | CRITICAL | **PASS** | `disc_diff=(5.41e-16, 3.21e-17)`, `0` analytical bound violations, `N=1..5 M0 (gap>=10m)` |
| `L5F_THM2P_02` | `L5F_THM2P_INV` | HIGH | **PASS** | `0 / 900` global 16-feature monotonicity drops |
| `L5F_THM2P_03` | `L5F_THM2P_INV` | HIGH | **FAIL** | `2/4000` fuzz rises; `cred=0.66x4`: `0.2497 M0` active → **`0.4275 M1` pure idle (`+1.364` free logit!)** |
| `L5F_THM2P_04` | `L5F_THM2P_INV` | HIGH | **PASS** | All 4 variable duty-cycle attacks (`1t/2m`, `1t/5m`, `2t/10m`, `4t/30m`) → `1.0000 M2` |
| `L5F_TWIN_01` | `L5F_PERIODIC_TWIN` | CRITICAL | **PASS** | `borgmatic` 4-job hourly: `0.0049 M0`, `95.0%` idle skip |
| `L5F_TWIN_02` | `L5F_PERIODIC_TWIN` | CRITICAL | **PASS** | `rclone` 3-job 20m sync: `0.0049 M0`, `95.0%` idle skip |
| `L5F_TWIN_03` | `L5F_PERIODIC_TWIN` | CRITICAL | **PASS** | `postgresql` 4-job 30m autovacuum: `0.0049 M0`, `95.0%` idle skip |
| `L5F_TWIN_04` | `L5F_PERIODIC_TWIN` | CRITICAL | **PASS** | `podman` 3-job 15m build: `0.0049 M0`, `95.0%` idle skip |
| `L5F_TWIN_05` | `L5F_PERIODIC_TWIN` | CRITICAL | **PASS** | `flatpak` daily + 48h fresh-PID cron: `[0.0146, 0.0146, 0.0146]` all `M0` |
| `L5F_M10D_01` | `L5F_M10D_INTERNALS` | CRITICAL | **FAIL** | `12/12` cold-demotion evictions on BOTH suspend (`1x600s`) & polling (`26x25s`) → **`0.00492 M0`!** |
| `L5F_M10D_02` | `L5F_M10D_INTERNALS` | HIGH | **PASS** | Family `+89s active / +91s pruned M0`; Global `+59s active / +61s pruned M0` |
| `L5F_M10D_03` | `L5F_M10D_INTERNALS` | HIGH | **PASS** | All 4 cross-pillar Stage-1 victims + hot M2 anchor survive 520-family P1/P2/P3/P4 floods |
| `L5F_M10D_04` | `L5F_M10D_INTERNALS` | HIGH | **PASS** | 9/9 hyphenated tools preserved & isolated; numeric PID/worker pools normalized |
| `L5F_M10D_05` | `L5F_M10D_INTERNALS` | MEDIUM | **PASS** | 1-tick `journald` & `containerd` `M0` in 8-fam storm; untrusted & numeric 4-worker worms caught |
| `L5F_SAFETY_01` | `L5F_SAFETY` | CRITICAL | **PASS** | `7/7` closed-loop `ImmuneEngine` invariants (`I2`, `E_sys`, M2 cap, `L3/L4->M5`, 0% FCR, thresholds, thaw) |
| `L5F_SAFETY_02` | `L5F_SAFETY` | CRITICAL | **PASS** | `8/8` atomic HMAC checkpoint tamper matrix + `rollback_calibration()` swarm clear |
