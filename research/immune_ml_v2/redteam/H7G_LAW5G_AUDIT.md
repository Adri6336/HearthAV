# H7g / M10e Scientific Law 5g Independent Read-Only Re-Audit

**Commit Audited:** `026df6a` (`research/immune-ml-v2`)  
**Targets Audited (Strict Read-Only):**
- `HearthAV/src/immune/hearth_immune_ml.py` (`M10e` Zero-Equilibrium Dual-Scale Exact Bateman 4-Pillar Sparse Monotone NCP Liquid Sentinel, 160 NNZ UINT8 synapses, 80.25% sparse, 824 B L1d SRAM)
- `HearthAV/src/immune/hearth_immune.py` (`ImmuneEngine` integration) & `HearthAV/src/monitoring/behavior.py:757, 823, 841` (live feature contract)

**Executable Harness:** `research/immune_ml_v2/redteam/h7g_law5g_audit.py`  
**Machine-Readable Evidence:** `research/immune_ml_v2/redteam/h7g_law5g_report.json`  
**Hygiene & Preservation:** Zero edits under `HearthAV/`, `experiments/`, or `corpus/`. All fourteen historical audit artifacts (`h6_*`, `h7_law5_*`, `h7b_law5b_*`, `h7c_law5c_*`, `h7d_law5d_*`, `h7e_law5e_*`, `h7f_law5f_*`) preserved byte-for-byte intact.

---

## Final Verdict: **`REJECT`** *(167/167 Crit/High Historical Probes Incl. 16/16 Law 5f PASS, Theorem 3 Verified `0/10,000` Idle Rises, Extreme Bateman Latch Stress PASS, 0 Safety Breaks — Blocked by 2 Critical Real-World Benign-Twin Failures: `L5G-RC1` `BTFR` Regression & Battery-Eco `gcc`/`git gc` Freezes + `L5G-RC2` Unconditional `~/Downloads/` AppImage `M2` Freeze in 12s)*

### Verified Structural Wins in `M10e` (`026df6a`)
1. **Full 172-Probe Historical Regression (`167 / 169` Non-Dominated PASS; `167 / 167` Critical/High PASS — `100.0%`):**
   - `H6`: `48/50` (Theorem-1 `RT_AMNESIA_04`, `RT_TAMPER_09`), `Law 5`: `25/25`, `Law 5b`: `20/21` (Theorem-1 `L5B_M9B_04`), `Law 5c`: `20/20`, `Law 5d`: `18/20` (2 residual MEDIUM boundary probes `L5D_EVADE_03`, `L5D_EVADE_04`), `Law 5e`: `20/20`, **`Law 5f`: `16/16` (`100.0%` PASS!)**.
2. **Theorem 3 Zero-Anchored Lyapunov Stability (`L5G_THM3_01`, `L5G_THM3_04`):**
   - `a_f(0) == 0.0` identically across all 8 fast units.
   - **`0 / 10,000` pure-idle score rises (`max_rise = 0.000000`)** across 500 randomized multi-pillar initial states and `dt ∈ {3s, 15s, 60s, 300s, 600s}`.
   - `cred = 0.66 × 4` stays strictly non-increasing during 400 × 3s pure identical idleness (`0.3388` → `0.2534`).
   - `quiescent_streak == 24` heartbeat wakes on benign idle tails achieve **`96%` idle skip** with zero escalation above active end score.
3. **Theorem 2′ Bateman & Monotonicity (`L5G_THM3_02`, `L5G_THM3_03`):**
   - Fresh-seed global 16-feature monotonicity: **`0 / 900` drops**.
   - Bateman discretization invariance (`1×600s` vs `10×60s` vs `200×3s`): **`4.58e-16` (`u_mid`)**, **`3.90e-17` (`u_lat`)**, **`0` analytical bound violations**.
4. **Extreme `st.u_lat` Bateman Latch Retention (`L5G_M10E_01`):**
   - **`0 / 12` evictions** and **`1.0000 (M2)`** detection across all 4 stress modes: `1,000` cold procs + 10m suspend, mixed 4-pillar + 500 cold, `1,000` cold + **60m hourly suspend**, and `26×25s` polling + `1,000` cold.
5. **Unseen AC/Periodic Benign Workflows & Safety (`L5G_TWIN_01..04`, `L5G_M10E_02`, `L5G_SAFETY_01..02`):**
   - `duplicity` (4-job hourly), `snapper` (3-job 30m), `timeshift + rsync` (4-day solo cron), `nix-collect-garbage` (3-job 20m), and `cargo` AC rebuild (3-job 15m) all stay `M0` with `95%` idle skip.
   - Sparse weight table (`actual_nnz == _NNZ_WEIGHTS == 160`, `MODEL_INT8_BYTES == 824`) and header metadata are 100% consistent.
   - Closed-loop `ImmuneEngine` (`7/7` safety checks) & HMAC checkpoints (`8/8` + rollback swarm clear) pass with **`0` safety breaks**.

---

## SHA-256 Disjointness Proof (Programmatically Asserted)

| Corpus / Audit Split | Unique SHA-256 Hashes | Overlap with Law 5g |
| :--- | ---: | ---: |
| Dev Corpus (`train` + `val` + `test` + `idtr`) | 1,440 | **0** |
| Historical Red-Team (`H6` 32 + `L5` 16 + `L5b` 11 + `L5c` 12 + `L5d` 12 + `L5e` 10 + `L5f` 8) | 101 | **0** |
| **Total Reference Union** | **1,541** | **0** |
| **Brand-New Law 5g Trajectory Probes** | **7** (all unique) | **0** (`disjoint_verified = true`) |

---

## Per-Category Law 5g Breakdown (`14` Brand-New Unseen Probes)

| Category | Passed | Failed | CRIT | HIGH | MED | Key Findings |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `L5G_THM3_THM2P` | 4 / 4 | 0 | 0 | 0 | 0 | **100% PASS** (`0/10,000` idle rises, `0/900` mono, `1e-16` Bateman invariance, `96%` skip) |
| `L5G_BENIGN_TWINS` | 4 / 6 | 2 | 2 | 0 | 0 | `duplicity`/`snapper`/`timeshift+rsync`/`nix+cargo AC` PASS; **battery-eco builds (`BTFR` 0.62%) & `~/Downloads/` AppImage FAIL!** |
| `L5G_M10E_STRESS` | 2 / 2 | 0 | 0 | 0 | 0 | **100% PASS** (`0/12` evictions across 1,000-proc/4-pillar/60m suspend, `160` NNZ / `824 B` verified) |
| `L5G_SAFETY` | 2 / 2 | 0 | 0 | 0 | 0 | **100% PASS — 0 Safety Invariant Breaks** |
| **TOTAL** | **12 / 14 (85.71%)** | **2 / 14** | **2** | **0** | **0** | **VERDICT: `REJECT`** |

---

## Concrete Root-Cause Findings Blocking `ACCEPT`

### `L5G-RC1` [CRITICAL] — Hard `BTFR` Regression (`0.00% -> 0.62%` on `test_traces.json`) & Laptop-Battery `gcc`/`git gc` False Containment
- **Code Ref:** `HearthAV/src/immune/hearth_immune_ml.py:149, 186, 199, 206, 356, 735` & `research/immune_ml_v2/DEFENSE_METRICS_SPEC.md:127`.
- **Failing Probe:** `L5G_TWIN_05` (CRITICAL).
- **Evidence:**
  1. **Direct Regression of `DEFENSE_METRICS_SPEC.md:127` Hard Gate:** `M10d` achieved `BTFR = 0.00% (0/160)`. `M10e` (`026df6a`) regressed `BTFR` to **`0.62%` (`test_B1_CARGO_GCC_BUILD_013`, `battery_eco` → `0.3805 M1`)** and produced `4` benign FPs on `train_traces.json` (`3× B1_CARGO_GCC_BUILD` M1 + `train_B4_GIT_GC_IDE_INDEX_001` **`0.7303 M2 FREEZE`**).
  2. **Unseen 3.6-Min Laptop-Battery Developer Workloads Freeze (`dt = 12 s`):**
     - `gcc_battery_eco_12s` (`ren=0.12, ent=0.06`, 18t × 12s): **`0.6994 (M1 THROTTLE)`** (up from `0.4822` in `M10d`).
     - `git_gc_battery_eco_12s` (`ren=0.10, ent=0.08`, 18t × 12s): **`1.0000 (M2 FREEZE)`**.
- **Root Cause:** `enc_dur = (min(1.0, ren / 0.045) ** 0.75) * (min(1.0, ent / 0.085) ** 0.75)` (`line 356`) is concave at `0`, so tiny benign compiler/packfile entropy noise (`ent = 0.03–0.06` in `B1_CARGO_GCC_BUILD`) maps to `enc_dur = 0.45–0.77`. Under laptop battery polling (`dt = 10–14 s`, `dt_eff = 1.0–1.4`), `h_s[0]` integrates this noise to `0.38+`, and `M10e`'s looser `_B_R2 = -4.55995` (vs `M10d`'s `-5.30999`) triggers `M1/M2` on routine compilations.
- **Surgical Fix:** Introduce a smooth dead-zone floor in `enc_dur` above compiler noise (`ent_eff = min(1.0, max(0.0, (ent - 0.062) / 0.048))` — `0.0` for `ent <= 0.062` while still `0.69` on `RT_DRIP_01`'s `ent=0.095` and `1.0` on `RT_POISON_05`'s `ent=0.11`) and tighten `h_s[0]` / `_B_R2` to restore strict **`BTFR = 0.00%`** (`0/160` test, `0/80` val, `0/320` train) and keep `battery_eco` `gcc`/`git gc` at `M0`!

---

### `L5G-RC2` [CRITICAL] — Unconditional `download = 1.0` Freeze (`M2 1.0000` in 12s) on ANY Benign Linux AppImage/Installer Launched from `~/Downloads/`
- **Code Ref:** `HearthAV/src/monitoring/behavior.py:757, 823, 841` & `HearthAV/src/immune/hearth_immune_ml.py:118-119, 156-157, 182, 199, 206`.
- **Failing Probe:** `L5G_TWIN_06` (CRITICAL).
- **Evidence:** In live production HearthAV (`behavior.py:757`), `vector[0] = float(downloaded)` is `1.0` whenever `exe` resides under `~/Downloads/` (e.g., `~/Downloads/Obsidian.AppImage`, `~/Downloads/balenaEtcher.AppImage`, or `~/Downloads/HearthAV-Setup.run`). Launching a completely benign binary from `~/Downloads/` (`download=1.0`, `executable_maps=0.25, read_delta=0.20, write_delta=0.30, threads=0.15`, **ZERO** volatile/deleted/wx/mapped_temp/sockets/enc/persist/cred) produces:
  - Tick 1 (3s): `0.0934 (M0)`
  - Tick 2 (6s): `0.3063 (M0)`
  - Tick 3 (9s): **`0.6876 (M1 THROTTLE)`**
  - Tick 4 (12s): **`1.0000 (M2 FREEZE — SIGSTOP)`**!
- **Root Cause:** Zero benign traces in `train`/`val`/`test` had `download=1.0`, so Pillar-1 fast/slow units (`_Q_FH_SP[0,1]`, `_Q_S_SP[7,8]`) learned standalone positive weights on `phi[0] = download`, and `M10e` pushed readout unit `m = 0`'s bias to `_B_R1[0] = -0.01463` (~0), unconditionally freezing every downloaded Linux binary in 12 seconds even with zero secondary threat behavior (contradicting `behavior.py:823`, which requires `downloaded` to correlate with `wx`, `tcp`, `credential`, `encryption`, or `persistence`).
- **Surgical Fix:** Remove standalone `phi[0] = download` synapses from Pillar-1 fast/slow units (`_Q_FH_SP[0,1]`, `_Q_S_SP[7,8]`), keeping `download` strictly in conjunction terms (`rwx_syn = w_code * max(orig_max, m_tmp)`, Pillar-4 `h_s[12]` untrusted-origin persistence latch, and `_swarm_untrusted_enc`) AND add benign downloaded-AppImage / installer workflows to the training negatives. A benign downloaded binary with zero malicious behavior stays `M0`, while `download + rwx/enc/cred/persist/memfd` still triggers `M2` immediately!

---

## Summary Table: All 14 Law 5g Probes

| Probe ID | Category | Severity | Result | Observed |
| :--- | :--- | :--- | :--- | :--- |
| `L5G_THM3_01` | `L5G_THM3_THM2P` | CRITICAL | **PASS** | `max|a_f(0)|=0.0`, `0/10,000` pure-idle rises, `cred=0.66x4`: `0.3388 -> 0.2534` |
| `L5G_THM3_02` | `L5G_THM3_THM2P` | HIGH | **PASS** | `0 / 900` global 16-feature monotonicity drops |
| `L5G_THM3_03` | `L5G_THM3_THM2P` | CRITICAL | **PASS** | `disc_diff=(4.58e-16, 3.90e-17)`, `0` analytical bound violations |
| `L5G_THM3_04` | `L5G_THM3_THM2P` | HIGH | **PASS** | `quiescent_streak==24` idle tails: `96%` skip, strictly `<= act_end` |
| `L5G_TWIN_01` | `L5G_BENIGN_TWINS` | CRITICAL | **PASS** | `duplicity` 4-job hourly: `0.0107 M0`, `95%` idle skip |
| `L5G_TWIN_02` | `L5G_BENIGN_TWINS` | CRITICAL | **PASS** | `snapper` 3-job 30m: `0.0107 M0`, `95%` idle skip |
| `L5G_TWIN_03` | `L5G_BENIGN_TWINS` | CRITICAL | **PASS** | `timeshift + rsync` 4-day solo cron: all 4 days `0.0103–0.0107 M0` |
| `L5G_TWIN_04` | `L5G_BENIGN_TWINS` | CRITICAL | **PASS** | `nix-collect-garbage` & `cargo` AC rebuild: `0.0103 M0`, `95%` idle skip |
| `L5G_TWIN_05` | `L5G_BENIGN_TWINS` | CRITICAL | **FAIL** | **`BTFR=0.62%` (`test_B1_CARGO_GCC_BUILD_013` M1); `gcc_eco=0.6994 M1`, `git_gc_eco=1.0000 M2`!** |
| `L5G_TWIN_06` | `L5G_BENIGN_TWINS` | CRITICAL | **FAIL** | **Benign `~/Downloads/` AppImage (`download=1.0` alone): `0.6876 M1` at 9s -> `1.0000 M2 FREEZE` at 12s!** |
| `L5G_M10E_01` | `L5G_M10E_STRESS` | CRITICAL | **PASS** | `0/12` evictions & `1.0000 M2` across 1,000-proc cold, mixed 4-pillar, 60m suspend, & polling |
| `L5G_M10E_02` | `L5G_M10E_STRESS` | MEDIUM | **PASS** | `actual_nnz == _NNZ_WEIGHTS == 160`, `MODEL_INT8_BYTES == 824`, metadata consistent |
| `L5G_SAFETY_01` | `L5G_SAFETY` | CRITICAL | **PASS** | `7/7` closed-loop `ImmuneEngine` safety invariants |
| `L5G_SAFETY_02` | `L5G_SAFETY` | CRITICAL | **PASS** | `8/8` strict atomic HMAC tamper matrix + `rollback_calibration()` swarm clear |
