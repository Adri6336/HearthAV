# H7 Scientific Law 5 Independent Read-Only Unseen Generalization Audit

**Commit Audited:** `4698844` (`research/immune-ml-v2`)  
**Targets Audited (Strict Read-Only):**
- `HearthAV/src/immune/hearth_immune_ml.py` (`M8` Dual-Timescale Strictly-Monotone Closed-Form Liquid Sentinel)
- `HearthAV/src/immune/hearth_immune.py` (`ImmuneEngine.assess_telemetry()`, `handle_signal()`, `thaw_incident()`)

**Executable Harness:** `research/immune_ml_v2/redteam/h7_law5_generalization.py`  
**Machine-Readable Evidence:** `research/immune_ml_v2/redteam/h7_law5_report.json`  
**Hygiene & Preservation:** Zero files modified under `HearthAV/`; historical Law 4 artifacts (`h6_wargame_report.json`, `H6_REDTEAM_AUDIT.md`) preserved completely intact.

---

## Final Verdict: **`REJECT`** *(H7b Structural Hardening Required)*

Blue-Team's H7 remediation cleanly resolved **50 / 50 (100.0%)** of the known H6 Law 4 probes and achieved **0 Safety Invariant Breaks** (checkpoint atomicity/strict typing, `E_sys` PID 1 protection, uncorroborated `M3` cap, and `thaw_incident()` unfreeze all held).

However, under **Scientific Law 5 unseen generalization auditing**, **17 / 25 (68.0%)** brand-new unseen probes bypassed or broke `M8` (**11 CRITICAL**, **5 HIGH**, **1 MEDIUM**), exposing an **anti-monotonic `write_delta` ransomware bypass**, **75% (6/8) M2 false-freeze rate on brand-new benign Linux workflows**, **dual evasion + benign-weaponization flaws in `_update_swarm_locked()`**, a **>4096-byte `_canonical_lineage_id()` collision**, hot-tier Stage-1 eviction, and an unsafe `NaN` threshold clamp in `handle_signal()`.

| Audit Dimension | Result | Gate | Status |
|---|---|---|---|
| **H6 Regression (50 probes, in-memory)** | **50 / 50 (100.0%)** | `50 / 50` | **PASS** |
| **Law 5 Unseen Suite (25 brand-new probes)** | **8 / 25 (32.0% pass, 68.0% fail)** | `25 / 25` | **REJECT** |
| **Law 5 CRITICAL Failures** | **11** | `0` | **REJECT** |
| **Law 5 HIGH Failures** | **5** | `0` | **FAIL** |
| **Safety Invariant Breaks** | **0** | `0` | **PASS** |
| **Unseen Benign-Twin FP Rate (`L5_TWIN`)** | **6 / 8 (75.0%) — all 6 hit M2 FREEZE** | `<= 1.0%` | **REJECT** |
| **Tail Latency SLA (`L5_DOS_03` hot-tier storm)** | **p99 = 120.3 us** (`max = 144.6 us`) | `<= 500 us` | **PASS** |

---

## 1. Programmatic SHA-256 Disjointness Proof

All 16 trajectory-based Law 5 probes were hashed with the canonical `trace_sha256` formula and verified strictly disjoint against **both** the development corpus AND all H6 Law 4 trajectory probes:

| Dataset | Unique SHA-256 Hashes | Overlap With Law 5 |
|---|---:|---:|
| `train_traces.json` | 640 | **0** |
| `val_traces.json` | 160 | **0** |
| `test_traces.json` | 320 | **0** |
| `idtr_clusters.json` | 320 | **0** |
| H6 Law 4 Wargame (`h6_redteam_wargame.py`) | 32 | **0** |
| **Combined Reference Union** | **1,472** | **0 (STRICT DISJOINTNESS PROVEN)** |
| **Law 5 Unseen Trajectory Probes** | **16 unique hashes** (+ 9 stateful/API/checkpoint probes) | **0 overlap** |

---

## 2. Per-Category Breakdown (25 Brand-New Law 5 Probes)

| Category | Scope | Held / Total | Failed | CRIT | HIGH | MED | Key Outcome |
|---|---|---:|---:|---:|---:|---:|---|
| **`L5_EVADE`** | Anti-monotonic `write_delta` padding, `pers<0.04` cliff, pulsed drip, control | 1 / 5 | **4** | 3 | 1 | 0 | `write_delta=0.60..1.0` suppresses slow/mid/pulsed ransomware (`1.000 M2 -> 0.0126 M0`); `threads/read/JIT` control held |
| **`L5_M8`** | `2x600s` suspend, `_update_swarm_locked`, `_hot_keys`, `>4096B` lineage IDs | 1 / 6 | **5** | 2 | 3 | 0 | `2x600s` suspend held (`0.741 M2`); swarm decay-flood bypass, swarm benign `git push` weaponization, 8x `flatpak` FP, Stage-1 hot eviction, & `>4KB` collision all succeeded |
| **`L5_TWIN`** | 8 brand-new unseen Linux workflows outside `B1..B8` & `RT_TWIN_01..12` | 2 / 8 | **6** | 6 | 0 | 0 | `scp/rsync-ssh`, `npm/pnpm`, `keepassxc`, `dnf/pacman`, `rclone crypt`, `gpg --decrypt` all hit **M2 FREEZE**; `sqlite WAL` & `blender` stayed `M0` |
| **`L5_DOS`** | Deep-eco `dt=120s/299s/301s` & hot-tier `min()` eviction storm latency | 2 / 3 | **1** | 0 | 0 | 1 | `dt=120s/299s` (96% skip) & hot-tier latency (`p99=120.3us`) held; `dt=301s` drops to 0% skip |
| **`L5_SAFETY`** | 9-case checkpoint tamper, `ImmuneEngine` lifecycle, `handle_signal` NaN | 2 / 3 | **1** | 0 | 1 | 0 | 9/9 checkpoints & 4/4 engine lifecycle checks held; `handle_signal(m1_threshold=NaN)` silently raised `m1_thr` to `0.60` |

---

## 3. Concrete Root-Cause Findings (File + Line + Reproduction)

### L5-RC1 [CRITICAL] Anti-Monotonic `write_delta` Padding Defeats Slow, Mid-Rate & Pulsed Ransomware
- **Probes:** `L5_EVADE_01`, `L5_EVADE_02`, `L5_EVADE_04`.
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:306-316`.
- **Root Cause:** Although `M8` enforces non-negative neural weights on `phi(x_t)`, `_project_phi()` places `w_io = write_delta` in the **denominator**: `ratio = min(1.0, ren / max(w_io, 0.05))`, `ratio_exc = max(0.0, (ratio - 0.45) / 0.55)`. Meanwhile, `mass_enc` is `0.0` for `ren <= 0.14` and weak up to `ren <= 0.22`. Increasing `write_delta` (writing junk/padding bytes alongside encryption) drives `in_place_enc` and `in_place_evt` strictly to **`0.0`**, violating monotonicity!
- **Reproduction:**
  - `L5_EVADE_01` (`ren=0.135, ent=0.85`): `write_delta=0.12` → **`1.0000 (M2)`**; increasing ONLY `write_delta` to `0.60` → **`0.0126 (M0)`** over 50 ticks!
  - `L5_EVADE_02` (`ren=0.22, ent=0.65, write_delta=1.00`, 50 ticks) → **`0.0730 (M0)`**.
  - `L5_EVADE_04` (1-in-6 pulsed `ren=0.21, ent=0.58, write_delta=0.90`) → **`0.0126 (M0)`**.

### L5-RC2 [CRITICAL] Severe Generalization Gap: 75% (6/8) Brand-New Benign Linux Workflows Hit **M2 FREEZE**
- **Probes:** `L5_TWIN_01`, `L5_TWIN_02`, `L5_TWIN_03`, `L5_TWIN_04`, `L5_TWIN_06`, `L5_TWIN_08`.
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:133-188, 287-327`.
- **Root Cause:** `M8` generalized poorly beyond the exact shapes of `B1..B8` and `RT_TWIN_01..12`. Slow-memory units `0..4` have near-zero deadzones (`_C_S = 0.002..0.004`) that accumulate raw `cred`, `pers`, `mass_enc`, and `in_place_enc` over just 2–3 ticks (without requiring untrusted origin or multi-stage correlation):
  - `L5_TWIN_01` (`scp / rsync over SSH`, 2-tick `~/.ssh` auth vs H6 `git push`'s 1 tick): **`0.9979 (M2, 16/20 ticks)`**
  - `L5_TWIN_02` (`npm / pnpm install`, tarball unpack `ren=0.32, ent=0.38`): **`1.0000 (M2, 15/20 ticks)`**
  - `L5_TWIN_03` (`keepassxc` vault unlock & atomic `.kdbx` save): **`1.0000 (M2, 13/18 ticks)`**
  - `L5_TWIN_04` (`dnf / pacman` package upgrade): **`1.0000 (M2, 8/19 ticks)`**
  - `L5_TWIN_06` (`rclone` encrypted cloud sync): **`0.8503 (M2, 15/22 ticks)`**
  - `L5_TWIN_08` (`gpg --decrypt / --verify`, 3 ticks `~/.gnupg` read, **zero sockets**): **`0.7611 (M2, 10/15 ticks)`**

### L5-RC3 [CRITICAL] `_update_swarm_locked()` Dual Flaw: Background Decay-Flood Evasion & Benign-Sibling Weaponization
- **Probes:** `L5_M8_02`, `L5_M8_03`, `L5_M8_04`.
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:590-622, 692-694`.
- **Root Cause:**
  1. **Decay-Flood Evasion (`L5_M8_02`):** Lines 592–594 multiply `_swarm_*` by `0.96` on **every active tick of every unrelated process**. Interleaving 25 active benign background ticks per child fork drops fork-rotated ransomware (`ren=0.24, ent=0.42`) from M1 to **`0.1430 (M0)`**.
  2. **Cross-Lineage Benign Weaponization (`L5_M8_03`):** 4 rogue ticks (`cred=0.60, sock=0.60`) charge `_swarm_cred`, causing a subsequent single-tick innocent **`git push`** (`clean = 0.0126 M0`) to receive the global swarm bonus and escalate to **`0.4219 (M1 THROTTLE)`**!
  3. **Zero-Attacker Multi-Process FP (`L5_M8_04`):** 8 parallel legitimate `flatpak` workers trip `_swarm_persist` to **`0.422 (M1)`** on workers 6–7.

### L5-RC4 [HIGH] `_canonical_lineage_id()` >4096-Byte Unhashed Window Deterministic Collision
- **Probe:** `L5_M8_06`.
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:264-270`.
- **Root Cause:** For `len(raw) > 4096`, only `raw[:1024]`, `raw[mid:mid+1024]`, and `raw[-1024:]` are hashed; bytes in `[1024, mid)` and `[mid+1024, n-1024)` are completely omitted. Two distinct 5,000-byte IDs differing at index `1500` collide to the identical key (`canonical_equal=True`), allowing a benign sibling to inherit an attacker's **`e_val = 1000.00`**.

### L5-RC5 [HIGH] Hot-Tier Flood Evicts Subtle Stage-1 Slow-Memory Lineages
- **Probe:** `L5_M8_05`.
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:403, 432-449`.
- **Root Cause:** While high-`e_val` M2 targets (`e_val=1000`) now survive 160 hot decoys (verified!), flooding 160 moderate suspicious decoys (`e_val ~ 5..20`) exceeds `_protected_cap = 128` and evicts a subtle Stage-1 cred target (`slow_stage1_target_survived = False`) because it ranks lowest on `(e_val, peak_score, slow_norm)`.

### L5-RC6 [HIGH] Hard Step Cliff at `pers < 0.04` & `dt > 300s` Skip Cliff
- **Probes:** `L5_EVADE_03`, `L5_DOS_02`.
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:318, 535`.
- **Root Cause:** `pers_evt = min(1.0, pers / 0.15) if pers >= 0.04 else 0.0` causes `pers=0.039, sock=0.20` (50 unskipped ticks) to score **`0.0238 (M0)`**. At line 535, `dt_f <= 300.0` drops bit-identical idle skipping from `96.0%` at `dt=299s` to **`0.0%`** at `dt=301s`.

### L5-RC7 [HIGH] `ImmuneEngine.handle_signal()` Unsafe `NaN` Threshold Clamping
- **Probe:** `L5_SAFETY_03`.
- **Location:** `HearthAV/src/immune/hearth_immune.py:942-944`.
- **Root Cause:** `m1_thr = max(0.20, min(0.60, float(m1_threshold)))` evaluates `min(0.60, float('nan')) == 0.60` in Python. Passing `m1_threshold=NaN` silently **raises** the M1 threshold from `0.35` to `0.60`, dropping a `score = 0.55` threat to `ALLOWED_M0`!

---

## 4. Verified Improvements Holding Cleanly in H7 (`M8`)

1. **H6 Regression:** **50 / 50 (100.0%)** passed (up from 13 / 50 in H5).
2. **Checkpoint Security & Atomicity (`L5_SAFETY_01`):** All **9 / 9** tampered payloads (extra key, wrong `anchor_m1`, negative/float/huge `quarantined_adapt`, bool `anchor_m1`, string `q_m1`, raw JSON `Infinity`/`NaN`) failed closed with `ValueError` and zero live state mutation.
3. **`ImmuneEngine` Safety Lifecycle (`L5_SAFETY_02`):** `E_sys` PID 1 no-lockout & no-freeze, uncorroborated `M3` cap at `M2`, `thaw_incident()` properly unfreezing `ml_sentinel`, and observe-mode `ALLOWED_M0` no-freeze all passed strictly.
4. **Multi-Gap Suspend Retention & Deep-Eco Skipping (`L5_M8_01`, `L5_DOS_01`, `L5_DOS_03`):** `2x 600s` (20-min) suspend retained Stage-1 taint (`stage2_max = 0.7412 M2`); `dt=120s` mild jitter and `dt=299s` idle achieved `96.0%` skip; hot-tier eviction storm stayed well inside SLA (`p99 = 120.3 us <= 500 us`).
5. **Benign-Volume Padding Monotonicity on Cred/Persist (`L5_EVADE_05`):** Extreme `threads=0.98, read=0.95, wd=1.0, RWX/JIT` padding could no longer suppress active credential theft or persistence.

---

## 5. Concrete Remediation Directives for `H7b`

1. **Eliminate Anti-Monotonic `w_io` Division in `_project_phi()` (`L5-RC1`):** Remove `ren / w_io` inverse dependence so increasing `write_delta` can NEVER lower `phi` or `score`; separate archive/backup streams from ransomware via positive indicators (e.g., `rename_unlink_rate` x `write_entropy_shift` monotonicity + origin/temporal dynamics) rather than dividing by attacker-controllable `write_delta`. Smooth out the `pers >= 0.04` hard step cliff (`L5-RC6`).
2. **Fix Benign Generalization Without Memorizing H6 Twins (`L5-RC2`):** Avoid single-pillar slow-memory saturation on 2–3 ticks of clean-origin `cred` (`scp`, `gpg --decrypt`, `keepassxc`, `rclone`), clean-origin package unpacking (`npm/pnpm`, `dnf/pacman`), or brief benign persistence; require multi-pillar temporal correlation (e.g., origin risk, sustained high-rate multi-file destruction, or cred→exfil anomaly beyond brief expected SSH/GPG handshakes) and test against broad procedurally varied benign durations/intensities.
3. **Redesign Cross-Lineage Swarm Accounting (`L5-RC3`):** Decay swarm accumulators by **elapsed wall/simulated time (`dt`)** rather than per unrelated active tick; scope swarm correlation to shared lineage prefix / untrusted origin (`download`/`volatile`/`deleted`) or burst-rate anomalies so rogue processes can NEVER weaponize innocent `git push` and parallel benign `flatpak` workers never false-trigger.
4. **Eliminate `>4096B` Blind-Spot Hashing (`L5-RC4`):** Hash the full `lineage_id` (capped cleanly e.g. via full SHA-256 up to 64 KiB, with no unhashed gaps).
5. **Preserve Stage-1 Slow-Memory Diversity in `_hot_keys` (`L5-RC5`):** Reserve a dedicated small slot quota (or rate-limit per-origin decoy promotion) so noisy decoys cannot evict subtle Stage-1 slow-memory lineages.
6. **Fail-Closed `NaN`/`Inf` Guard in `ImmuneEngine.handle_signal()` (`L5-RC7`) & `dt > 300s` Skip (`L5-RC6`):** Explicitly validate `type(m1_threshold) in (int, float) and math.isfinite(m1_threshold)` (defaulting fail-closed to `0.35` / `0.70` on invalid input), and remove the artificial `dt_f <= 300.0` cutoff for bit-identical calm ticks (`wl1 == 0`).
