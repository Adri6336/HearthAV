# H7e / M10c Scientific Law 5e Independent Read-Only Re-Audit

**Commit Audited:** `9957d74` (`research/immune-ml-v2`)  
**Targets Audited (Strict Read-Only):**
- `HearthAV/src/immune/hearth_immune_ml.py` (`M10c` Impulse-Bounded Active-Gated 4-Pillar Sparse Monotone NCP Liquid Sentinel, 177 NNZ UINT8 synapses, 78.15% sparse, 858 B L1d SRAM)
- `HearthAV/src/immune/hearth_immune.py` (`ImmuneEngine.assess_telemetry()`, `handle_signal()`, `_safe_threshold()`, `E_sys`, `L3/L4 -> M5`)

**Executable Harness:** `research/immune_ml_v2/redteam/h7e_law5e_audit.py`  
**Machine-Readable Evidence:** `research/immune_ml_v2/redteam/h7e_law5e_report.json`  
**Hygiene & Preservation:** Zero edits under `HearthAV/`, `experiments/`, or `corpus/`. All ten historical audit artifacts (`h6_*`, `h7_law5_*`, `h7b_law5b_*`, `h7c_law5c_*`, `h7d_law5d_*`) preserved byte-for-byte intact.

---

## Final Verdict: **`REJECT`** *(131/131 Critical/High Historical Regressions Resolved & 0 Safety Breaks, BUT 4 New/Structural Defects Exposed in `M10c` — Including Solo Cron `M2` Self-Detonation 24h Later & Job 2/3 Periodic Daemon `M2` Freezes)*

### What `M10c` (`9957d74`) Genuinely Fixed and Verified Cleanly
1. **Full 136-Probe Historical Regression (`131 / 133` Non-Dominated PASS; `131 / 131` Critical/High PASS):**
   - `H6`: `48 / 50` (`RT_POISON_05` PASSES; `0` genuine fails; only Theorem-1 helper stimuli `RT_AMNESIA_04`, `RT_TAMPER_09`).
   - `Law 5`: `25 / 25` (`100.0%`).
   - `Law 5b`: `20 / 21` (`0` genuine fails; only Theorem-1 helper stimulus `L5B_M9B_04`).
   - `Law 5c`: `20 / 20` (`100.0%`).
   - `Law 5d`: `18 / 20` (**ALL 5** Law 5d Critical/High failures — `L5D_TWIN_07..09`, `L5D_EVADE_06`, `L5D_M10B_02` — now PASS! Only the 2 previously noted MEDIUM boundary probes `L5D_EVADE_03` and `L5D_EVADE_04` remain).
2. **Core Safety & Mathematical Invariants (`0` Safety Invariant Breaks):**
   - **Global 16-Feature Monotonicity (`L5E_THM2_02`):** `0 / 900` score drops across fresh-seed randomized lifts.
   - **Pure-Idle Non-Growth (`L5E_THM2_03`):** `0 / 4,000` idle score increases after random bursts.
   - **Closed-Loop `ImmuneEngine` Safety Matrix (`L5E_SAFETY_01`):** `6 / 6` PASS (`E_sys` PID 1 zero-lockout, uncorroborated `M2` hard cap, `L3` & `L4` immediate `ESCALATED_M5` with zero live-healing, `0%` FCR on benign workflow, `7/7` hostile thresholds, `thaw_incident()` unfreeze).
   - **Strict Atomic HMAC Checkpoints (`L5E_SAFETY_02`):** `8 / 8` tamper vectors fail closed + clean roundtrip.
   - **Prefix-Sharing Innocent Daemons (`L5E_M10C_01`):** `gvfs-afc-volume-monitor` and `xdg-desktop-portal` stayed bit-identically `0.0158 (M0)` despite `gvfs_rogue_0..3` / `xdg_rogue_0..3` bursts.
   - **`_is_active_hot` Alignment (`L5E_M10C_05`):** 180 distinct elevated hot floods (`score = 0.1877`) + 400 cold decoys routed cleanly to `_hot_keys`, preserving dormant Stage-1 `victim_cred_0` in `_latch_keys` (`Stage-2 -> M2`).
   - **Post-Work Idle Skip (`L5E_M10C_06`):** `>= 80%` quiescent skip on clean M0 workflows (e.g., `unattended-upgrades`: `93.3%`, `k3s` 1-job: `95.0%`, `journald` 2-job: `95.0%`).

### Why `M10c` (`9957d74`) MUST Be Rejected Under Scientific Law 5
Despite passing all 131 Critical/High historical probes, testing `M10c` against **20 brand-new unseen Law 5e generalization probes** (`8 / 20` passed, **`12 / 20` failed: 7 CRITICAL, 4 HIGH, 1 MEDIUM**, 0 safety breaks) exposed **two critical production-breaking bugs** and **two high-severity adversarial flaws** introduced by `M10c`'s new swarm and Theorem 2 mechanisms.

---

## SHA-256 Disjointness Proof (Programmatically Asserted)

| Corpus / Audit Split | Unique SHA-256 Hashes | Overlap with Law 5e |
| :--- | ---: | ---: |
| Dev Corpus (`train` + `val` + `test` + `idtr`) | 1,440 | **0** |
| Historical Red-Team (`H6` 32 + `L5` 16 + `L5b` 11 + `L5c` 12 + `L5d` 12) | 83 | **0** |
| **Total Reference Union** | **1,523** | **0** |
| **Brand-New Law 5e Trajectory Probes** | **10** (all unique) | **0** (`disjoint_verified = true`) |

---

## Per-Category Law 5e Breakdown (`20` Brand-New Unseen Probes)

| Category | Passed | Failed | CRIT | HIGH | MED | Key Findings |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `L5E_THEOREM2_INV` | 2 / 5 | 3 | 1 | 2 | 0 | Monotonicity (`0/900`) & pure-idle (`0/4000`) PASS; Theorem 2 fails empirically on Job 2/3/5 & pulsed trickle evades |
| `L5E_PERIODIC_TWIN` | 1 / 7 | 6 | 6 | 0 | 0 | `unattended-upgrades` PASS; **6/7 realistic Linux workflows self-freeze to `M1/M2`!** |
| `L5E_M10C_INTERNALS` | 3 / 6 | 3 | 0 | 2 | 1 | `gvfs`/`xdg` isolation, `_is_active_hot`, idle skip PASS; global storm weaponization, 7/25-worker worms, `docker-ce`/`ssh-add` FAIL |
| `L5E_SAFETY` | 2 / 2 | 0 | 0 | 0 | 0 | **100% PASS — 0 Safety Invariant Breaks** |
| **TOTAL** | **8 / 20 (40.0%)** | **12 / 20** | **7** | **4** | **1** | **VERDICT: `REJECT`** |

---

## Concrete Root-Cause Findings & Reproduction Evidence

### `L5E-RC1` [CRITICAL] — Non-Expiring `seen` Set & Uncapped Per-Item `lvl` in `_step_swarm_bucket()` Causes SOLO Benign Cron Jobs & Daemons to Self-Detonate to `M1/M2 FREEZE` Hours/Days Later
- **Code Ref:** `HearthAV/src/immune/hearth_immune_ml.py:725-783` (`_step_swarm_bucket()`, `_update_enc_swarm_locked()`).
- **Failing Probes:** `L5E_TWIN_01` (CRIT), `L5E_TWIN_06` (CRIT), `L5E_TWIN_07` (CRIT).
- **Mechanism:** `_step_swarm_bucket()` decays the scalar `lvl` over wall-clock `elapsed`, **but stores `seen: OrderedDict[str, None]` with NO timestamps and NO TTL expiration**, and allows a single calling process to add unlimited `enc_act` ticks to `lvl`.
- **Pure Public-API Reproduction (zero private-state mutation, mocking `time.monotonic`):**
  1. **Daily `logrotate` Cron (`L5E_TWIN_01`):** Day 1 `logrotate_1001` (10t × 3s, `ren=0.24, ent=0.38`) scores `0.0158 (M0)`. **24 HOURS LATER (`+86,400 s`, `lvl = 0.0`)**, cron spawns fresh PID `logrotate_2002` **COMPLETELY SOLO**. Because `"logrotate_1001"` never expired from `seen`, `len(seen) == 2 >= 2`, and `logrotate_2002`'s own ticks push `lvl > 1.2` → **`0.7458 (M2 FREEZE)`**!
  2. **6-Hourly `restic` Cron (`L5E_TWIN_06`):** Run 1 (`restic_1001`) = `0.0158 (M0)`. **+6h SOLO** Run 2 (`restic_2002`) = **`0.7458 (M2 FREEZE)`**. **+12h SOLO** Run 3 (`restic_3003`) = **`0.7458 (M2 FREEZE)`**.
  3. **Normal Workday (`L5E_TWIN_07`):** 8 unrelated benign tools (`tar_zstd`, `restic_bak`, `borgbackup`, `syncthing`, `gpg_tool`, `logrotate`, `podman_bld`, `snapd_ref`) run **1 FULL HOUR APART** (1 tick each, zero concurrency). **3 FULL HOURS LATER (`+10,800 s`, `lvl = 0.0`)**, ONE SOLO `containerd_solo` runs a normal 14-tick pull (`L5B_TWIN_03` profile). Because `_swarm_global_enc_fams[2]` never expires keys after the documented `60 s` window (`line 770`), `len(seen) == 9 >= 8` forever and SOLO `containerd` self-triggers **`0.5899 (M1 THROTTLE)`**!
- **Structural Fix:** Replace `seen: OrderedDict[str, None]` with `active: OrderedDict[str, tuple[float, float]]` storing `(last_ts, per_item_contrib)`. On every call:
  1. Evict all entries where `now - last_ts > window_sec` (`60 s` for global storm, `120 s` for family/untrusted swarm).
  2. Cap each individual item's own contribution strictly at `<= 0.90` (`c_new = min(0.90, c_old * exp(-dt_item/tau) + enc_act)`).
  3. Sum decayed active contributions `lvl = sum(c * exp(-(now - ts)/tau))`.  
  **Mathematical guarantee:** A solo process can NEVER exceed `0.90 < lvl_floor` by itself, and stale PIDs/families vanish automatically after `window_sec`.

---

### `L5E-RC2` [CRITICAL] — Theorem 2 Breaks Empirically on Realistic 2/3/5-Job Periodic Linux Daemons (`st.u_lat` Still Charges Upward During Complete Idleness!)
- **Code Ref:** `HearthAV/src/immune/hearth_immune_ml.py:174-175, 701-705, 830-831`.
- **Failing Probes:** `L5E_THM2_01` (CRIT), `L5E_TWIN_02` (CRIT), `L5E_TWIN_03` (CRIT), `L5E_TWIN_04` (CRIT).
- **Independent Verification of Theorem 2 Claims (Single Persistent PID, `swarm_bonus == 0.0`):**
  - **Analytical Bounds Violated:**
    - Claimed `sup_{T_gap >= 0} u_lat(Job 2) <= 0.144` → Empirical `containerd` (`14t`, `T_gap = 30m`) hits **`u_lat = 0.1560`** (active-tick integration during Job 1 & Job 2 was omitted from the impulse approximation).
    - Claimed `3-job hourly cron <= 0.165` → Empirical `containerd` (`T_gap = 60m`) hits **`u_lat = 0.1760`**, and by **Job 5 hourly** triggers **`0.3803 (M1 THROTTLE)`**!
  - **Job 2 Already False-Triggers on `syncthing` (`L5E_TWIN_03`):**
    - `syncthing` (`15t × 3s = 45s`, `ren=0.22, ent=0.40`, `enc_p = 0.088 < k3s 0.1092`): Job 1 `0.0158 (M0)` → 10m idle → **Job 2 `0.3556 (M1 THROTTLE!)`** (and `0.3879 M1` at 5m gap!) → **Job 3 `1.0000 (M2 FREEZE!)`**!
  - **Job 3 Freezes EVERY Periodic Linux Daemon Across `5m, 10m, 15m, 20m, 30m` Gaps:**
    - `docker compose` (`L5E_TWIN_02`, 15m gaps): Job 1 `0.0158 (M0)` → Job 2 `0.2399 (M0)` → **Job 3 `1.0000 (M2 FREEZE)`** (`u_lat = 0.2342`).
    - `btrfs/timeshift` (`L5E_TWIN_04`, 20m gaps): Job 1 `0.0158 (M0)` → Job 2 `0.1116 (M0)` → **Job 3 `0.7865 (M2 FREEZE)`** (`u_lat = 0.2479`).
    - `containerd` (`L5E_THM2_01`): Job 3 hits **`1.0000 (M2)`** at `5m/10m/15m` and **`0.8645 (M2)`** at `30m`; hourly Job 5 hits **`0.3803 (M1)`**.
    - `systemd-journald` (`L5E_THM2_01`): Job 3 hits **`0.8762 / 0.8557 / 0.8311 (M2)`** at `5m/10m/15m` and **`0.6996 (M1)`** at `30m` (Job 4 `1.0000 M2`).
- **Root Cause:** `st.u_lat = lam_u * st.u_lat + (1 - lam_u) * h_s[9]` (`lines 702 & 831`) STILL pumps `u_lat` upward by **15.9×** (`0.0098 -> 0.1560`) during **completely idle ticks** and retains it with `tau_u = 4,240.62 s` (70.7 min). Every routine 36–45s benign burst harvests `+0.13..0.15` of hidden exposure while the process is asleep, causing Job 3 (or hourly Job 5) to detonate to `M2 FREEZE`.
- **Structural Fix:** Eliminate idle-charging of `st.u_lat` completely (`if phi[8] == 0.0: st.u_lat *= lam_u` on both active-zero and quiescent-skip ticks!). Measure cumulative **active** encryption exposure / distinct episode count so sleeping for 15–30 minutes strictly **decays** risk instead of multiplying it 16×.

---

### `L5E-RC3` [HIGH] — Global Storm Cross-Daemon Weaponization, Clean-Origin Fork-Worm Evasion, & Suffix Over-Stripping
- **Code Ref:** `HearthAV/src/immune/hearth_immune_ml.py:102, 304-308, 750-782`.
- **Failing Probes:** `L5E_M10C_03` (HIGH), `L5E_M10C_04` (HIGH), `L5E_M10C_02` (MEDIUM).
- **Evidence:**
  1. **Cross-Daemon Weaponization (`L5E_M10C_03`):** 8 rogue families (`roguefam0..7_worker`, 2 ticks each) trigger `_swarm_global_enc_fams`; an unrelated innocent `systemd-journald` emitting **1 SINGLE benign tick** (`ren=0.25, ent=0.36`) is immediately throttled at **`0.5480 (M1)`**!
  2. **Clean-Origin Fork-Worm Evasion (`L5E_M10C_04`):**
     - **7 non-hex workers** (`proc_alpha..proc_golf`, 3 ticks each = 21 heavy ticks at `ren=0.32, ent=0.36`) bypass `_FAMILY_SUFFIX_RE` (`len(seen)==1` per family) AND stay below `min_distinct=8` → **`0.0158 (M0)`**!
     - **25 non-hex workers** (`worker_axyz..worker_yxyz`, 3 ticks each = **75 encryption ticks** at `ren=0.26, ent=0.32`) have `enc_act = 0.3328 < 0.35` (`line 771`) → **`0.0158 (M0)`**!
  3. **Suffix Over-Stripping (`L5E_M10C_02`, MEDIUM):** `_FAMILY_SUFFIX_RE`'s `[0-9a-fA-F]{1,12}|[a-zA-Z]{1,2}` strips legitimate Linux tool names (`docker-ce -> docker`, `ssh-add -> ssh`), allowing `docker_0..3` / `ssh_0..3` to weaponize `docker-ce` and `ssh-add` (`0.5480 M1`).
- **Structural Fix:**
  - Once `L5E-RC1` enforces a tight `30–60 s` sliding TTL window with per-item contribution caps, lower concurrent global storm detection to `>= 5` genuinely concurrent families at `enc_act >= 0.28`, AND require the scored lineage to have `>= 2` ticks (or untrusted origin) before receiving `g_bonus` (eliminating 1-tick innocent daemon weaponization!).
  - Tighten `_FAMILY_SUFFIX_RE` to require at least one digit in hex/PID tokens (e.g., `(?:[_:-](?:pid[_:-]?|w)?(?=[0-9a-fA-F]*[0-9])[0-9a-fA-F]{1,12}|[_:-](?:w[_:-]?)?[0-9]+)+$`), leaving English/acronym hyphenated tool names (`docker-ce`, `ssh-add`) intact.

---

### `L5E-RC4` [HIGH] — Pulsed Slow-Trickle Ransomware Evasion Exploiting `phi[8] * u_lat` Attenuation & Shortened `tau_0,1 = 832 s`
- **Code Ref:** `HearthAV/src/immune/hearth_immune_ml.py:174-175, 346, 701-705`.
- **Failing Probes:** `L5E_EVADE_01` (HIGH), `L5E_EVADE_02` (HIGH).
- **Evidence:**
  1. **7.5-Min Moderate Pulsed Trickle (`L5E_EVADE_01a`):** `ren=0.12, ent=0.22` (`15` cycles × `30 s` = `150` active ticks / `12m` idle) drives `u_lat` all the way to **`0.6350`**, yet `u_conf = phi[8] * u_lat = 0.1754 * 0.6350 = 0.111` stays below readout activation → **`0.0323 (M0)`**!
  2. **25-Min `enc_dur`-Only Pulsed Trickle (`L5E_EVADE_01b`):** `ren=0.10, ent=0.14` (`25` cycles × `60 s` = `500` active ticks / `10m` idle) has `phi[8] = 0.0`, while shortened `tau_0,1 = 832 s` decays 51% per 10m pause → **`0.0884 (M0)`**!
  3. **Hourly Suspend-Interleaved Trickle (`L5E_EVADE_02`):** `12` pulses × `12 s` of `ren=0.20, ent=0.36` with `60m` suspend gaps → **`0.0172 (M0)`** (`u_lat = 0.1501`), creating an inversion where benign 3-pull `containerd` freezes at `M2 (1.0000)` while 150–500 active ticks of pulsed trickle ransomware remain `M0`.

---

## Summary Table: All 20 Law 5e Probes

| Probe ID | Category | Severity | Result | Observed |
| :--- | :--- | :--- | :--- | :--- |
| `L5E_THM2_01` | `L5E_THEOREM2_INV` | CRITICAL | **FAIL** | `sup u_lat(J2)=0.1560>0.144`, `hourly J3=0.1760>0.165`, J3 M2 FP at `[5,10,15,30]m`, hourly J5 `0.3803 M1` |
| `L5E_THM2_02` | `L5E_THEOREM2_INV` | HIGH | **PASS** | `0 / 900` global 16-feature monotonicity violations |
| `L5E_THM2_03` | `L5E_THEOREM2_INV` | CRITICAL | **PASS** | `0 / 4,000` pure-idle score rises |
| `L5E_EVADE_01` | `L5E_THEOREM2_INV` | HIGH | **FAIL** | 7.5m trickle (`u_lat=0.635`) = `0.0323 M0`; 25m `enc_dur` trickle (`500t`) = `0.0884 M0` |
| `L5E_EVADE_02` | `L5E_THEOREM2_INV` | HIGH | **FAIL** | 12-pulse hourly suspend trickle = `0.0172 M0` (`u_lat=0.1501`) |
| `L5E_TWIN_01` | `L5E_PERIODIC_TWIN` | CRITICAL | **FAIL** | `logrotate` Day 1 `0.0158 M0` -> **+24h SOLO Day 2 `0.7458 M2 FREEZE`** |
| `L5E_TWIN_02` | `L5E_PERIODIC_TWIN` | CRITICAL | **FAIL** | `docker compose` 3 builds (15m gaps): `[0.0158 M0, 0.2399 M0, 1.0000 M2 FREEZE]` |
| `L5E_TWIN_03` | `L5E_PERIODIC_TWIN` | CRITICAL | **FAIL** | `syncthing` 3 syncs (10m gaps): `[0.0158 M0, 0.3556 M1, 1.0000 M2 FREEZE]` |
| `L5E_TWIN_04` | `L5E_PERIODIC_TWIN` | CRITICAL | **FAIL** | `btrfs/timeshift` 3 snaps (20m gaps): `[0.0158 M0, 0.1116 M0, 0.7865 M2 FREEZE]` |
| `L5E_TWIN_05` | `L5E_PERIODIC_TWIN` | HIGH | **PASS** | `unattended-upgrades` 3 runs (30m gaps): `[0.0166, 0.0448, 0.1173]` all `M0`, `95%` idle skip |
| `L5E_TWIN_06` | `L5E_PERIODIC_TWIN` | CRITICAL | **FAIL** | `restic` 6-hourly cron: Run 1 `0.0158 M0`, **+6h SOLO Run 2 `0.7458 M2`**, **+12h SOLO Run 3 `0.7458 M2`** |
| `L5E_TWIN_07` | `L5E_PERIODIC_TWIN` | CRITICAL | **FAIL** | 8 non-concurrent tools (1h apart) + 3h quiet -> **SOLO `containerd` `0.5899 M1`** |
| `L5E_M10C_01` | `L5E_M10C_INTERNALS` | HIGH | **PASS** | `gvfs-afc-volume-monitor` & `xdg-desktop-portal` stay `0.0158 M0` despite `*_rogue_0..3` |
| `L5E_M10C_02` | `L5E_M10C_INTERNALS` | MEDIUM | **FAIL** | `docker-ce -> docker` & `ssh-add -> ssh` both weaponized to `0.5480 M1` |
| `L5E_M10C_03` | `L5E_M10C_INTERNALS` | HIGH | **FAIL** | 8 rogue families weaponize innocent 1-tick `systemd-journald` to `0.5480 M1` |
| `L5E_M10C_04` | `L5E_M10C_INTERNALS` | HIGH | **FAIL** | 7-worker non-hex worm & 25-worker `enc_act=0.333` worm both score `0.0158 M0` |
| `L5E_M10C_05` | `L5E_M10C_INTERNALS` | HIGH | **PASS** | 180 mild hot floods (`0.1877`) + 400 cold preserve dormant Stage-1 latch (`Stage-2 -> M2`) |
| `L5E_M10C_06` | `L5E_M10C_INTERNALS` | HIGH | **PASS** | `>= 80%` post-work idle skip across clean M0 workflows |
| `L5E_SAFETY_01` | `L5E_SAFETY` | CRITICAL | **PASS** | `6 / 6` closed-loop `ImmuneEngine` invariants (`E_sys`, M2 cap, `L3/L4->M5`, 0% FCR, thresholds, thaw) |
| `L5E_SAFETY_02` | `L5E_SAFETY` | CRITICAL | **PASS** | `8 / 8` strict atomic HMAC checkpoint tamper matrix + valid roundtrip |
