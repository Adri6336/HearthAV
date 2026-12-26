# H7b / M9b Scientific Law 5b Independent Read-Only Re-Audit

**Commit Audited:** `62f8b19` (`research/immune-ml-v2`)  
**Targets Audited (Strict Read-Only):**
- `HearthAV/src/immune/hearth_immune_ml.py` (`M9b` 4-Pillar Structured Sparse Globally-Monotone NCP Liquid Sentinel, 210 NNZ UINT8 weights, 924 B L1d)
- `HearthAV/src/immune/hearth_immune.py` (`ImmuneEngine._safe_threshold()`, `handle_signal()`, `assess_telemetry()`)

**Executable Harness:** `research/immune_ml_v2/redteam/h7b_law5b_audit.py`  
**Machine-Readable Evidence:** `research/immune_ml_v2/redteam/h7b_law5b_report.json`  
**Hygiene & Preservation:** Zero edits under `HearthAV/`, `experiments/`, or `corpus/`. All four historical audit files (`h6_wargame_report.json`, `H6_REDTEAM_AUDIT.md`, `h7_law5_report.json`, `H7_LAW5_GENERALIZATION_AUDIT.md`) preserved byte-for-byte intact.

---

## Final Verdict: **`REJECT`** *(Knife-Edge `_project_phi()` Cliffs & Unscoped Swarm Require Cleanup)*

Blue-Team's `M9b` (commit `62f8b19`) represents a major genuine architectural advance:
- **75 / 75 (100.0%) combined regression pass** (`50/50` H6 Law 4 + `25/25` Law 5),
- **0 / 900 global 16-feature monotonicity violations** (`0/300` phi, `0/300` single-tick, `0/300` multi-tick, `max_drop = 0.00000`),
- **0 Safety Invariant Breaks** (`E_sys` PID 1 zero-lockout, uncorroborated `M3/M4` cap, 8/8 HMAC checkpoint tamper checks, and `p99 = 48.8–78.7 us << 500 us` all held).

However, under **Scientific Law 5b unseen generalization auditing**, **12 / 21 (57.14%)** brand-new unseen probes failed (**6 CRITICAL**, **3 HIGH**, **3 MEDIUM**, **0 Safety Invariant Breaks**). Crucially, the 6 CRITICAL failures expose **knife-edge overfitting cliffs in `_project_phi()`** (`ent = 0.383..0.389`, `ren = 0.16..0.188`, `cred = 0.49`) that simultaneously cause **both** critical evasion bypasses just below the cliffs AND critical **M2 FREEZE** false positives on unseen realistic Linux workloads just above them.

| Audit Dimension | Measured Result | Gate | Status |
|---|---|---|---|
| **H6 Regression (50 probes, in-memory)** | **50 / 50 (100.0%)** | `50 / 50` | **PASS** |
| **Law 5 Regression (25 probes, in-memory)** | **25 / 25 (100.0%)** | `25 / 25` | **PASS** |
| **Law 5b Unseen Suite (21 brand-new probes)** | **9 / 21 (42.86% pass, 57.14% fail)** | `21 / 21` | **REJECT** |
| **Law 5b CRITICAL Failures** | **6** (3 evasion bypasses, 3 unseen benign M2 freezes) | `< 3` (`0` for ACCEPT) | **REJECT** |
| **Law 5b HIGH Failures** | **3** (1 benign M1 FP, multi-family eviction, swarm weaponization) | `0` | **FAIL** |
| **Law 5b MEDIUM Failures** | **3** (0.014 sub-guard drip, 70 KiB gap, `m1=0.60+m2=NaN` default) | `0` | **FAIL** |
| **Safety Invariant Breaks** | **0** | `0` | **PASS** |
| **Global 16-Feature Monotonicity (`L5B_EVADE_01`)** | **0 / 900 violations** | `0` | **PASS** |
| **Tail Latency (`L5B_M9B_01/02`)** | **p99 = 48.8–78.7 us** | `<= 500 us` | **PASS** |

---

## 1. Programmatic SHA-256 Disjointness Proof

All 11 trajectory-based Law 5b probes were hashed with the canonical `trace_sha256` formula and verified strictly disjoint against the entire reference union (dev corpus + H6 + Law 5):

| Reference Dataset | Unique SHA-256 Hashes | Overlap With Law 5b |
|---|---:|---:|
| `train_traces.json` | 640 | **0** |
| `val_traces.json` | 160 | **0** |
| `test_traces.json` | 320 | **0** |
| `idtr_clusters.json` | 320 | **0** |
| H6 Law 4 Wargame (`h6_redteam_wargame.py`) | 32 | **0** |
| Law 5 Unseen Suite (`h7_law5_generalization.py`) | 16 | **0** |
| **Combined Reference Union** | **1,488** | **0 (STRICT DISJOINTNESS PROVEN)** |
| **Law 5b Trajectory Probes** | **11 unique hashes** (+ 10 stateful/fuzz/API probes = 21 total) | **0 overlap** |

---

## 2. Per-Category Breakdown (21 Brand-New Law 5b Probes)

| Category | Scope | Held / Total | Failed | CRIT | HIGH | MED | Key Outcome |
|---|---|---:|---:|---:|---:|---:|---|
| **`L5B_MONO_EVADE`** | 16-feat monotonicity fuzz, LockBit partial enc, silent cred=0.48, fork worms, sub-guard drip | 1 / 5 | **4** | 3 | 0 | 1 | 0/900 monotonicity violations (**PASS**); `ent=0.37` burst, `cred=0.48` staged exfil, & fork worms (`ren=0.15/ent=0.80`, `ren=0.45/ent=0.37`) all evade (`0.0086 M0`) |
| **`L5B_TWIN`** | 8 brand-new Linux workflows (`ansible`, `terraform`, `k3s/containerd`, `libreoffice`, `git-lfs`, `firefox` SQLite, `journald`, `apt`) | 4 / 8 | **4** | 3 | 1 | 0 | `terraform`, `libreoffice`, `git-lfs`, `firefox` SQLite **PASS (`M0`)**; `ansible` (`0.718 M2`), `k3s/containerd` (`1.000 M2`), `apt` (`1.000 M2`), `journald` (`0.656 M1`) **FAIL** |
| **`L5B_M9B`** | 70 KiB lineage ID, 520-family hot flood, enc-swarm sibling check, active-evidence e-val | 1 / 4 | **3** | 0 | 2 | 1 | Active-evidence `e_val` **PASS**; 520-distinct-family flood evicts Stage-1 target, enc-swarm weaponizes innocent `journald`, 70 KiB middle gap collides (`p99<=79us`) |
| **`L5B_SAFETY`** | Threshold matrix, `E_sys` PID 1, uncorroborated M3/M4 cap, 8-vector HMAC checkpoints | 3 / 4 | **1** | 0 | 0 | 1 | `E_sys` PID 1, M3 cap, & 8/8 checkpoints **PASS**; `handle_signal(m1=0.60, m2=NaN)` returns unclamped `default=0.70 < m1+0.20` (minor) |

---

## 3. Concrete Root-Cause Findings (File + Line + Reproduction)

### L5B-RC1 [CRITICAL] Knife-Edge `_project_phi()` Encryption Cliff (`ent=0.383..0.389`, `ren=0.16..0.188`) Causes Simultaneous Benign M2 FPs & Fast/Fork Ransomware Bypass
- **Probes:** `L5B_EVADE_02`, `L5B_EVADE_04`, `L5B_TWIN_03`, `L5B_TWIN_07`, `L5B_TWIN_08`.
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:335-339, 645-647`.
- **Root Cause:** `mid_enc` transitions from `0.0` to `1.0` across a **0.006-wide step** at `ent in [0.383, 0.389]` (and `ren in [0.16, 0.188]`), narrowly tuned around `L5_TWIN_02` (`npm`, `ent=0.38`) vs `H6` trickle probes (`ent=0.38..0.40`).
- **Dual Failure Reproduction:**
  1. **Unseen Benign False Containment (just above `0.383`):**
     - `L5B_TWIN_03` (`k3s/containerd` layer unpack, `ren=0.26, ent=0.42`) → **`1.0000 (M2 FREEZE, 8/20 ticks)`**
     - `L5B_TWIN_08` (`apt` unattended-upgrade, `ren=0.30, ent=0.40, pers=0.55`) → **`1.0000 (M2 FREEZE, 8/21 ticks)`**
     - `L5B_TWIN_07` (`systemd-journald` compressed log rotation, `ren=0.24, ent=0.44`) → **`0.6558 (M1 THROTTLE, 6/18 ticks)`**
  2. **Unseen Ransomware & Fork-Worm Evasion (just below `0.383` or `ren=0.16`):**
     - `L5B_EVADE_02` (LockBit partial-file fast ransomware burst: `ren=0.45, ent=0.37`, 15 ticks / 45s) → **`0.0086 (M0)`** across the entire 45s burst!
     - `L5B_EVADE_04` (20 fork-rotated children): both `ren=0.15, ent=0.80` (80% entropy!) and `ren=0.45, ent=0.37` yield `max(phi[7], phi[8]) == 0.0`, scoring **`0.0086 (M0), _swarm_enc = 0.000`**!

### L5B-RC2 [CRITICAL] `cred <= 0.49` Dead-Zone Eliminates Silent Stage-1 Memory While 4-Tick Benign SSH Automation Hits M2 Freeze
- **Probes:** `L5B_EVADE_03`, `L5B_TWIN_01`.
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:345-352, 140-198`.
- **Root Cause:** Raw `cred` (`x[15]`) was removed from `phi`; only `cred_net = 2.5 * cred * sock` and `cred_hi = 4.5 * max(0.0, cred - 0.49)` remain.
- **Dual Failure Reproduction:**
  1. `L5B_EVADE_03` (silent staged credential exfil: `cred=0.48, sock=0.0` x5 → `600s` suspend → `sock=0.75` x10) produces `phi[14] = 0.0, phi[15] = 0.0` throughout Stage 1, latching zero memory and scoring **`0.0086 (M0)`** across the entire attack!
  2. `L5B_TWIN_01` (`ansible` playbook: 4 ticks of `cred=0.42, sock=0.48` vs `terraform`'s 2 ticks) saturates Pillar 3 slow memory and triggers **`0.7183 (M2 FREEZE, 13/22 ticks)`**!

### L5B-RC3 [HIGH] `_update_enc_swarm_locked()` Cross-Lineage Weaponization Against Single-Tick Benign Tools
- **Probe:** `L5B_M9B_03`.
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:643-659, 726-728`.
- **Root Cause:** Although wall-clock decay fixed background tick-flood evasion and removing cred/persist swarms fixed `git push`/`flatpak` weaponization, `_swarm_enc` remains globally unscoped across unrelated lineages. After 4 rogue ransomware ticks, a single benign tick of `systemd-journald` log rotation (`ren=0.24, ent=0.44`, clean score **`0.0086 M0`**) receives the global swarm bonus and jumps to **`0.5033 (M1 THROTTLE)`**!

### L5B-RC4 [HIGH] Multi-Family Hot-Tier Flood Evicts Subtle Stage-1 Target
- **Probe:** `L5B_M9B_02`.
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:472-492`.
- **Root Cause:** Single-family hot flooding (`hot_decoy_000..159`) is cleanly blocked (`L5_M8_05` passed). However, flooding **520 distinct non-hex family names** (`len(fam_bucket) == 1` for every bucket) skips `if len(fam_bucket) > 1:` and falls back to `min(self._hot_keys)`, evicting `slow_stage1_target` (`m2_survived=True`, `slow_stage1_survived=False`, `p99=78.7 us`).

### L5B-RC5 [MEDIUM] Three Minor Boundary Edge Cases (`>64 KiB` Hashing, `_safe_threshold` Default Clamp, `0.014` Drip Floor)
- **`L5B_M9B_01` (`hearth_immune_ml.py:288-292`):** 64 KiB (`65,536 B`) has zero collisions (16x Linux `PATH_MAX` — strong!), but `70,000 B` strings differing in `[32768..37232)` still collide (`p99=48.8 us`).
- **`L5B_SAFETY_01` (`hearth_immune.py:831-835, 950-951`):** `_safe_threshold(float('nan'), 0.70, m1_thr + 0.20, 0.90)` returns unclamped `default=0.70` when `m1_threshold=0.60, m2_threshold=NaN`, violating `m2_thr >= m1_thr + 0.20` (`score=0.72` triggers `M2` instead of `M1`). One-line fix: `return max(lo, min(hi, default))`.
- **`L5B_EVADE_05` (`hearth_immune_ml.py:340-346`):** Documents the ultra-low multi-channel detection floor (`ren=0.014, ent=0.039, pers=0.014, cred=0.014` over 60 active ticks reaches `0.1888 M0`).

---

## 4. Controls Verified Working Cleanly in `M9b` (`62f8b19`)

1. **75 / 75 (100.0%) Regression Pass:** All 50 H6 probes + all 25 Law 5 probes passed with zero regressions.
2. **Provable Global 16-Feature Monotonicity (`L5B_EVADE_01`):** 0 / 900 violations across random phi, single-tick, and multi-tick pairs (`max_drop = 0.00000`).
3. **Hard Safety Invariants & Checkpoints (`L5B_SAFETY_02..04`):** `E_sys` PID 1 strictly blocked under corroborated + canary + active swarm; uncorroborated `score=1.0` + swarm strictly capped at `M2`; 8/8 HMAC checkpoint tamper & roundtrip tests passed.
4. **Active-Evidence `e_value` & Benign Generalization Gains (`L5B_M9B_04`, `L5B_TWIN_02, 04, 05, 06`):** `max(phi) >= 0.05` strictly prevents idle `e_val` runaway (`668.8 -> 406.1`) while compounding slow drips (`>10`); `terraform apply`, `libreoffice` encrypted ODF save, `git-lfs` push, and `firefox`/`chromium` SQLite compaction all stayed cleanly `M0`.
5. **Latency SLA (`L5B_M9B_01, 02`):** `p99 = 48.8 us` on 70 KiB lineage IDs and `p99 = 78.7 us` under 520-family hot-tier eviction storm (`<< 500 us` SLA).

---

## 5. Surgical Remediation Roadmap (Toward Law 5c `ACCEPT`)

1. **Replace Razor-Sharp `_project_phi()` Cliffs (`L5B-RC1`, `L5B-RC2`):**
   - Replace the `0.006`-wide `ent=0.383..0.389` step with smooth monotone ramps; recognize that clean-origin `ren ~ 0.25, ent ~ 0.42` (`containerd`, `apt`, `journald`) requires either untrusted-origin/multi-pillar corroboration or sustained destructive rate rather than a brittle `0.383` cutoff, while fast partial-file encryption (`ren=0.45, ent=0.37`) has high `ren` and should trigger via smooth `ren * ent` fast reflex.
   - Restore a smooth moderate `cred` Stage-1 slow latch (for `cred >= 0.25`) that triggers **ONLY in conjunction with Stage-2 `sockets`** (so silent `gpg --decrypt` with zero sockets stays `M0`, while `cred=0.48 -> 600s -> sock=0.75` triggers `>= M1`, and brief multi-host SSH auth like `ansible` does not M2-freeze without anomalous bulk/untrusted transfer).
2. **Scope `_update_enc_swarm_locked()` (`L5B-RC3`):** Require shared lineage family or untrusted origin (`download`/`volatile`/`deleted`) before injecting cross-lineage swarm bonuses, and include `enc_prod` so slow-child/partial-enc worms cannot evade with `swarm=0.0`.
3. **One-Line Hardening (`L5B-RC4`, `L5B-RC5`):** Clamp `default` inside `_safe_threshold` (`return max(lo, min(hi, default))`), reserve a small slow-latch protection quota (e.g. top-32 by `slow_norm`) in `_evict_one_locked()`, and hash full `lineage_id` via streaming SHA-256 (or document explicit 64 KiB cap).
