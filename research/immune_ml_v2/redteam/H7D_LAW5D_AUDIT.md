# H7d / M10b Scientific Law 5d Independent Read-Only Re-Audit

**Commit Audited:** `43fd632` (`research/immune-ml-v2`)  
**Targets Audited (Strict Read-Only):**
- `HearthAV/src/immune/hearth_immune_ml.py` (`M10b` Active-Gated Smooth 4-Pillar NCP Liquid Sentinel, 177 NNZ UINT8 synapses, 858 B L1d SRAM)
- `HearthAV/src/immune/hearth_immune.py` (`ImmuneEngine._safe_threshold()`, `handle_signal()`, `assess_telemetry()`)

**Executable Harness:** `research/immune_ml_v2/redteam/h7d_law5d_audit.py`  
**Machine-Readable Evidence:** `research/immune_ml_v2/redteam/h7d_law5d_report.json`  
**Hygiene & Preservation:** Zero edits under `HearthAV/`, `experiments/`, or `corpus/`. All eight historical audit artifacts (`h6_*`, `h7_law5_*`, `h7b_law5b_*`, `h7c_law5c_*`) preserved byte-for-byte intact.

---

## Final Verdict: **`REJECT`** *(Down to 1 Critical Root Cause — `st.u_lat` Idle-Charging Mousetrap Freezes Periodic Daemons on Job 2 — Plus 1 High Parent-Stem Collision)*

`M10b` (commit `43fd632`) is **very close to production acceptance** and achieved decisive, verified wins across nearly every audit axis:
- **113 / 113 (100.0%) non-dominated historical probes PASSED** (`48/50` H6 + `25/25` Law 5 + `20/21` Law 5b + `20/20` Law 5c; 0 genuine regression failures, only the 3 Theorem-1-dominated helper stimuli),
- **0 / 900 global 16-feature monotonicity violations** (`L5D_EVADE_01`) AND **0 / 4,000 pure-idle non-growth violations** (`L5D_EVADE_02`),
- **6 / 6 (100%) brand-new single-job Linux benign workflows stayed `M0`** both active AND across 20-min post-work idle (`restic`, `nix/guix`, `snapd`, `sqlite3+gzip`, `curl+tar`, `sshfs`),
- **Exact-`tau` quiescent skip fidelity (`L5D_EVADE_05`):** skipped `10 / 11` idle ticks across a 20-min suspend gap while retaining Stage-1 cred taint (`s2_max = 0.7355 M2`),
- **`_latch_by_family` mixed 3-tier flood (`L5D_M10B_01`):** both M2 anchor and victim Stage-1 latch survived 150 single-family latches + 150 hot + 400 cold decoys,
- **2 / 2 (100%) `L5D_SAFETY` PASS & 0 Safety Invariant Breaks** (`7/7` hostile thresholds, `E_sys` PID 1, `M3/M4` cap, non-dominated thaw/sync, `8/8` atomic HMAC checkpoints).

**HOWEVER**, white-box ODE analysis uncovered **one remaining critical operational defect (`L5D-RC1`, 3 CRITICAL failures)** plus **one high parent-stem collision (`L5D-RC2`, 2 HIGH failures)**:
- Although `u_conf` no longer fires *during* pure idle, **`st.u_lat` still silently charges upward from `h_s[9]` (`tau = 2.85 hr`) during idle ticks** (`hearth_immune_ml.py:696, 815`). Consequently, **3 / 3 realistic periodic long-lived Linux daemons** (`containerd`, `systemd-journald`, `vscode`) stay `M0` on Job 1 and during 15 min idle, then **immediately detonate to `M2 FREEZE (1.0000)` on Job 2** (`containerd` hits `0.9225 M2` on tick 1!).

| Audit Dimension | Measured Result | Gate | Status |
|---|---|---|---|
| **Historical Regressions (116 probes, in-memory)** | **113 / 113 non-dominated PASSED (0 genuine fails)** | `0 genuine fails` | **PASS** |
| **Law 5d Unseen Suite (20 brand-new probes)** | **13 / 20 (65.0% pass, 35.0% fail)** | `20 / 20` | **REJECT** |
| **Law 5d CRITICAL / HIGH / MED Failures** | **3 CRIT, 2 HIGH, 2 MED** | `< 3 CRIT` (`0` for ACCEPT) | **REJECT** |
| **Safety Invariant Breaks (`L5D_SAFETY`)** | **0 (2 / 2 PASS)** | `0` | **PASS** |
| **Global Monotonicity / Pure-Idle Non-Growth** | **0 / 900 & 0 / 4,000 violations** | `0` | **PASS** |
| **Single-Job New Benign Workflows (`L5D_TWIN_01..06`)** | **6 / 6 (100%) `M0`** (active + 20-min idle) | `100%` | **PASS** |
| **2-Cycle Periodic Linux Daemons (`L5D_TWIN_07..09`)** | **0 / 3 `M0` (3 / 3 hit `M2 FREEZE 1.000` on Job 2!)** | `100%` | **REJECT** |

---

## 1. Programmatic SHA-256 Disjointness Proof

All 12 trajectory-based Law 5d probes were hashed canonically and verified strictly disjoint against the entire **1,511-hash** reference union:

| Reference Dataset | Unique SHA-256 Hashes | Overlap With Law 5d |
|---|---:|---:|
| Dev Corpus (`train`+`val`+`test`+`idtr`) | 1,440 | **0** |
| H6 Law 4 Wargame | 32 | **0** |
| Law 5 Unseen Suite | 16 | **0** |
| Law 5b Unseen Suite | 11 | **0** |
| Law 5c Unseen Suite | 12 | **0** |
| **Combined Reference Union** | **1,511** | **0 (STRICT DISJOINTNESS PROVEN)** |
| **Law 5d Trajectory Probes** | **12 unique hashes** (+ 8 stateful/fuzz/API probes = 20 total) | **0 overlap** |

---

## 2. Per-Category Breakdown (20 Brand-New Law 5d Probes)

| Category | Held / Total | Failed | CRIT | HIGH | MED | Summary |
|---|---:|---:|---:|---:|---:|---|
| **`L5D_INV_EVADE`** | 3 / 6 | **3** | 0 | 1 | 2 | Monotonicity (0/900), pure-idle non-growth (0/4000), & exact-`tau` skip fidelity **PASS**; distinct-stem clean worm (HIGH), `38/30` 45s & `cred=0.42` boundaries (MED) |
| **`L5D_TWIN`** | 6 / 9 | **3** | 3 | 0 | 0 | **6/6 single-job benign workflows PASS `M0`**; **3/3 periodic daemons (`containerd`, `journald`, `vscode`) hit `M2 FREEZE (1.000)` on Job 2!** |
| **`L5D_M10B`** | 2 / 3 | **1** | 0 | 1 | 0 | `_latch_by_family` mixed flood & `256/512 KiB` SLA **PASS**; `systemd_rogue_*` -> `systemd-journald` stem collision weaponization **FAIL (HIGH)** |
| **`L5D_SAFETY`** | 2 / 2 | **0** | 0 | 0 | 0 | **100% PASS:** 7/7 thresholds, `E_sys` PID 1, M3/M4 cap, thaw/sync, 8/8 HMAC checkpoints |

---

## 3. Concrete Root-Cause Findings (File + Line + Reproduction)

### L5D-RC1 [CRITICAL] `st.u_lat` Idle-Charging Mousetrap Freezes Periodic Long-Lived Linux Daemons (`containerd`, `systemd-journald`, `vscode`) on Job 2!
- **Probes:** `L5D_TWIN_07`, `L5D_TWIN_08`, `L5D_TWIN_09` (3 / 3 periodic daemons hit **M2 FREEZE `1.0000`**!).
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:695-700, 814-815`.
- **Root Cause:** Although `u_conf` (`h_s[2]`) is now active-gated by `phi[8]` so pure idle never raises `score`, lines 696 and 815 STILL compute `st.u_lat = lam_u * st.u_lat + (1 - lam_u) * h[H_FAST + 9]` **during idle ticks (including inside quiescent skips!)**. Because `h_s[9]` decays over `2.85 hours` (`_TAU_S[9] = 10,265.8 s`), 15 minutes of idleness after a benign Job 1 silently charges `st.u_lat` up to `~0.80`, cocking a mousetrap that detonates on the **first 1–3 ticks of Job 2**:
  - `L5D_TWIN_07` (`containerd` 2nd image pull 15m later): `job1 = 0.0442 (M0)` → `idle15m = 0.0238 (M0, 14/15 skips)` → **`job2 tick 1 = 0.9225 → 1.0000 (M2 FREEZE)`**!
  - `L5D_TWIN_08` (`systemd-journald` 2nd log rotation 15m later): `job1 = 0.0162 (M0)` → `idle15m = 0.0154 (M0)` → **`job2 = 1.0000 (M2 FREEZE)`**!
  - `L5D_TWIN_09` (`vscode` 2nd remote workspace sync 15m later): `job1 = 0.0191 (M0)` → `idle15m = 0.0162 (M0)` → **`job2 = 1.0000 (M2 FREEZE)`**!
- **Surgical Fix:** On idle ticks (`phi[8] == 0`, including quiescent skip at line 815), **strictly decay `st.u_lat`** (`st.u_lat *= lam_u`) instead of pumping it from `h_s[9]`! Only integrate `st.u_lat` when `phi[8] > 0` (active encryption evidence). Then 15 minutes of idle drains `st.u_lat` cleanly toward 0, so periodic `containerd`/`journald`/`vscode` stay `M0` across arbitrary cycles all day long while continuous/active trickle ransomware still accumulates cleanly!

### L5D-RC2 [HIGH] Parent-Stem Prefix Collision Weaponization (`systemd_rogue_*` → `systemd-journald` M1) & Distinct-Stem Clean-Origin Worm
- **Probes:** `L5D_M10B_02`, `L5D_EVADE_06`.
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:743-766`.
- **Root Cause:** Line 749 `stem = family.split("_", 1)[0].split("-", 1)[0]` merges unrelated Linux binaries sharing generic vendor/subsystem prefixes (`systemd-*`, `gvfs-*`, `xdg-*`, `python3-*`). Four rogue ticks from `systemd_rogue_0..3` contaminate `bucket_id = "systemd"`, pushing an innocent single-tick `systemd-journald` log rotation from **`0.0154 (M0)`** to **`0.5476 (M1 THROTTLE)`** (`L5D_M10B_02`). Meanwhile, a clean-origin 20-distinct-stem fork worm (`alpha`..`tango`, `ren=0.30, ent=0.40`) scores **`0.0154 (M0)`** (`L5D_EVADE_06`), whereas the untrusted-origin cross-stem worm catches cleanly at **`1.0000 (M2)`**.
- **Surgical Fix:** Do NOT split across `"-"` when grouping parent stems (or only strip trailing 1–2 char worker suffixes like `_aa`/`_01`, NOT arbitrary words like `_rogue` vs `-journald`!), keeping unrelated Linux daemons like `systemd-journald` strictly isolated from `systemd_rogue_*`!

### L5D-RC3 [MEDIUM — Non-Blocking Boundary Notes]
- **`L5D_EVADE_03` (`ren=0.38, ent=0.30`, 15 ticks):** `enc_p = 0.114 < 0.121` scores `0.0800 (M0)` during the 45s window (while `42/32` catches cleanly at `1.0000 M2`).
- **`L5D_EVADE_04` (`cred=0.42` x4 → `600s` → `sock=0.70`):** Reaches `0.2548 (M0)` (graceful floor just below `cred=0.45`, which passes).
- **Post-Blip Idle Skip Note (`L5D_TWIN_03`, `L5D_TWIN_06`):** `snapd_refresh` (`active=0.298 M0, e_val=1.458`) and `sshfs_sync` (`active=0.210 M0`) stay `M0` cleanly, but `st.e_val > 1.2` (decaying at `tau=3600s`) suppresses quiescent skipping (`0/20`) during the 20-min post-work idle window. Faster idle `e_val` decay when `last_score < 0.35` recovers 100% post-work skipping cleanly.
