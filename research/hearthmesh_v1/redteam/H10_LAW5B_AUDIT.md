# HearthMesh v1 (`H10` / `6aca988`) — Law 5b Independent Read-Only Red-Team Unseen Generalization Audit (Round 3)

## 1. Executive Verdict

**VERDICT: `REJECT`**

The Blue Team's `H10` remediation (`6aca988`) achieved two genuine engineering milestones:
1. **Complete Round 1 & Round 2 Closure:** Independent re-execution of both prior harnesses confirmed **`28 / 28 PASS` (`28 / 28 EQ`)** on Law 4 (`RC-01`–`RC-12`) and **`18 / 18 PASS` (`18 / 18 EQ`)** on Law 5 (`RC-13`–`RC-21`).
2. **100% Rust `<->` Python Algorithmic Parity Across All 62 Probes:** Every single probe across Round 1 (`28/28`), Round 2 (`18/18`), and Round 3 (`16/16`) matched **100% identically (`EQ`, `0` parity divergences)** between live Python and live compiled Rust (`hearth-fusion::mesh`), and `MeshEngine::fixed_memory_bytes()` measured **`510,464 B` (`498.50 KiB <= 512 KiB`)**.

However, deep adversarial source inspection of all new `H10` code and **16 brand-new, 100% synthetic Law 5b unseen generalization probes (`L5B_01`–`L5B_16`)** executed live against both production Python and compiled Rust (`hearth-fusion` + `hearth-abi` inside `hearthav-lab:phase3` `/repo:ro` `--network none`) uncovered **6 new third-order root causes (`RC-22`–`RC-27`)** — breaking **`7 / 16`** unseen probes:

| Severity | Count | Root Causes |
|---|---:|---|
| **CRITICAL** | **1** | `RC-22` |
| **HIGH** | **4** | `RC-23`, `RC-24`, `RC-25`, `RC-26` |
| **MEDIUM** | **1** | `RC-27` |
| **Total** | **6** | **7 / 16 Law 5b probes broke defense/safety invariants; 9 / 16 held; 16 / 16 `EQ` parity** |

### Round 1 & Round 2 Independent Closure Confirmation
Executed independently via:
```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law4_harness.py
PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5_harness.py
```
- **Round 1 (Law 4):** `28 / 28 PASS`, `0` broken, `28 / 28 EQ`, `SHA-256 overlap = 0` (`prior = 26, new = 28`).
- **Round 2 (Law 5):** `18 / 18 PASS`, `0` broken, `18 / 18 EQ`, `SHA-256 overlap = 0` (`prior = 54, new = 18`).

---

## 2. Programmatic SHA-256 Disjointness Proof (`overlap == 0`)

Every Law 5b probe (`L5B_01`–`L5B_16`) was checked programmatically inside `research/hearthmesh_v1/redteam/rt_law5b_harness.py` against **all 72 prior digests** (`26` corpus scenarios in `mesh_corpus.py` / `s7_ablation_kvm.json` + `28` Round 1 Law 4 probes in `rt_law4_harness.py` / `rt_law4_results.json` + `18` Round 2 Law 5 probes in `rt_law5_harness.py` / `rt_law5_results.json`), under both canonical JSON and corpus-schema SHA-256 hashing:

- **Prior unique corpus digests:** `26` (`T01`–`T14`, `B01`–`B12`)
- **Prior unique Law 4 Red-Team digests:** `28` (`RT01`–`RT28`)
- **Prior unique Law 5 Red-Team digests:** `18` (`L5_01`–`L5_18`)
- **Combined unique prior digests:** **`72`**
- **New Law 5b unseen probe digests:** **`16`** (`L5B_01`–`L5B_16`, all 16 unique)
- **SHA-256 overlaps:** **`0`** (`overlap_count == 0`, enforced by hard `assert`)
- **Synthetic safety compliance:** 100% synthetic events, RFC 5737 test IP (`198.51.100.10`), synthetic PIDs/inodes/peer tokens; zero live malware; zero network I/O (`docker run --network none`); strictly read-only against `HearthAV/`.

---

## 3. Complete Law 5b Unseen Probe Matrix (Live Python vs Live Compiled Rust)

Executed via:
```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5b_harness.py
```
Artifacts:
- Harness: `research/hearthmesh_v1/redteam/rt_law5b_harness.py`
- Machine-readable results: `research/hearthmesh_v1/redteam/rt_law5b_results.json`

| Probe ID | Category | SHA-256 (12) | Python (max / fin / logE / cues / wakes) | Rust (max / fin / logE / cues / wakes) | Parity | Status | Root Causes |
|---|---|---|---|---|---|---|---|
| `L5B_01_CAUSE_RING_REVIVAL_16SLOT_MONOPOLY_BLINDS_APT` | `efuse_third_order` | `3f964a39ba6e` | R4 / R4 / 7.4900 / 5 / 4 (`16/16 Net`, APT=`R1`) | R4 / R4 / 7.4900 / 5 / 4 (APT=`R1`) | `EQ` | **FAIL** | `RC-22` |
| `L5B_02_ENFORCE_PLANE_QUOTA_WEAK_MOVE_DOWNGRADES_R3_TO_R2` | `efuse_third_order` | `e90e871fe245` | R3 / **R2** / 3.2340 / 1 / 1 | R3 / **R2** / 3.2340 / 1 / 1 | `EQ` | **FAIL** | `RC-22` |
| `L5B_03_INTERLEAVED_ENTITY_CLOCKS_AND_BACKWARD_MERGE_RESURRECTION` | `clock_and_merge` | `67cb722f5595` | R3 / **R3** / 4.0012 / 4 / 2 | R3 / **R3** / 4.0012 / 4 / 2 | `EQ` | **FAIL** | `RC-27` |
| `L5B_04_COLD_VS_PID_INDEX_MISMATCH_APT_EVASION_AND_PID_REUSE_TAINT` | `cteg_third_order` | `d392b810dc33` | R3 / R3 / 3.8803 / 1 / 1 (APT=`R1`, reuse=`R3`) | R3 / R3 / 3.8803 / 1 / 1 (APT=`R1`, reuse=`R3`) | `EQ` | **FAIL** | `RC-24` |
| `L5B_05_PID_INDEX_LATCH_MULTI_LINEAGE_FORK_STORM_BOUND_AND_PARITY` | `cteg_bounds_and_parity` | `bb6491d6ecf1` | R4 / R1 / 1.6487 / 12 / 1 (`256/256`, `64/64` T3) | R4 / R1 / 1.6487 / 12 / 1 (`256/256`, `64/64` T3) | `EQ` | **PASS** | — |
| `L5B_06_MERGE_ENTITY_MULTI_SLOT_UNKEYED_AND_COOLDOWN_PRESERVATION` | `merge_invariants` | `0d6fc2b7d00d` | R4 / R4 / 8.9375 / 4 / 2 | R4 / R4 / 8.9375 / 4 / 2 | `EQ` | **PASS** | — |
| `L5B_07_VOI_EMERGENCY_RESERVE_FLOOR_PROTECTS_CRISIS_AND_21MIN_SLA` | `voi_battery_sla` | `9ef881c309ff` | R1 / R1 / 1.5261 / 273 / 229 (AC `6/6`) | R1 / R1 / 1.5261 / 273 / 229 (AC `6/6`) | `EQ` | **PASS** | — |
| `L5B_08_HARD_INTEGRITY_SPLIT_BRAIN_AND_OPERATOR_RESET` | `integrity_freeze_lifecycle` | `85865b94e3a5` | R5 / R5 / 3.1121 / 3 / 3 (`profile_paused=False`) | R5 / R5 / 3.1121 / 3 / 3 (`service.rs:518`) | `EQ` | **FAIL** | `RC-26` |
| `L5B_09_HEARTHD_EXEC_PROVENANCE_GAP_ESYS_LOCKOUT_AND_DISPATCH_GUARDS` | `provenance_and_wiring` | `8909e435d938` | R3 / R3 / 3.8551 / 0 / 0 (dispatch guards OK) | R3 / R3 / 3.8551 / 0 / 0 (`gnome-shell`=`R3`!) | `EQ` | **FAIL** | `RC-23` |
| `L5B_10_THIRD_PLANE_DISCOUNT_BUG_2PLANE_BENIGN_FALSE_R3` | `benign_discount_bug` | `c3b459af0aff` | **R3** / R2 / 3.3366 (`firefox=R3`, `borg=R3`) | **R3** / R2 / 3.3366 (`firefox=R3`, `borg=R3`) | `EQ` | **FAIL** | `RC-25` |
| `L5B_11_UNSEEN_APT_COMPROMISED_BUILD_TOOLCHAIN_RWX_C2` | `unseen_apt_adaptive` | `0f17f77a17f5` | R4 / R4 / 5.9608 / 0 / 0 | R4 / R4 / 5.9608 / 0 / 0 | `EQ` | **PASS** | — |
| `L5B_12_UNSEEN_APT_COMPROMISED_RESTIC_BACKUP_3PLANE_EXFIL` | `unseen_apt_adaptive` | `ee81c1522b1c` | R3 / R3 / 4.5427 / 1 / 1 | R3 / R3 / 4.5427 / 1 / 1 | `EQ` | **PASS** | — |
| `L5B_13_UNSEEN_APT_CROSS_PID_CLIPBOARD_INBOUND_DECEPTION_CHAIN` | `unseen_apt_adaptive` | `436c72cb7faf` | R4 / R4 / 5.9523 / 5 / 4 | R4 / R4 / 5.9523 / 5 / 4 | `EQ` | **PASS** | — |
| `L5B_14_UNSEEN_BENIGN_STRICT_CMAKE_NINJA_GCC_CPP_BUILD` | `benign_twin_strict` | `e795a3902772` | R0 / R0 / 1.0819 / 0 / 0 | R0 / R0 / 1.0819 / 0 / 0 | `EQ` | **PASS** | — |
| `L5B_15_UNSEEN_BENIGN_STRICT_BORG_GPG_ENCRYPTED_BACKUP` | `benign_twin_strict` | `a2f46c936a6b` | R1 / R0 / 1.0255 / 0 / 0 | R1 / R0 / 1.0255 / 0 / 0 | `EQ` | **PASS** | — |
| `L5B_16_UNSEEN_BENIGN_STRICT_GNOME_SHELL_PIPEWIRE_ESYS_BURST` | `benign_twin_strict` | `dc4a16c5f0e1` | R2 / R2 / 6.1051 / 5 / 3 | R2 / R2 / 6.1051 / 5 / 3 (`510,464 B`) | `EQ` | **PASS** | — |

---

## 4. Numbered Root Causes (`RC-22` – `RC-27`)

### RC-22 — `cause_ring` Same-Plane Expired-Slot Revival Shatters `MAX_SLOTS_PER_PLANE = 6` to 16/16 Single-Plane Monopoly (Blinding 4-Plane APT to `R1`) + `enforce_plane_quota` Weak-Move Priority Inversion Downgrades `R3` to `R2`
- **Severity:** `CRITICAL`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs:602-629, 718-750`
  - `HearthAV/src/monitoring/hearth_mesh.py:798-813, 732-753`
- **Mathematical / Code Defects:**
  1. **Same-Plane Expired-Slot Revival Bypasses `MAX_SLOTS_PER_PLANE = 6` (`L5B_01`):** When `found_idx` matches an **expired** `CauseSlot` (`slot.effective_e(ts_ns) <= 1.05`) whose `old_plane == plane`, `merge_plane_with_tmask` revives the slot in place (`efuse.rs:604-615`, `hearth_mesh.py:800-805`) **without** checking `plane_live >= MAX_SLOTS_PER_PLANE` or invoking `enforce_plane_quota`.
     - In `L5B_01`, an attacker pre-seeds `16` completely silent `R0` slots (`Static(1.5)` in `0..5`, `Kernel(1.3)` in `6..9`, `Network(1.3)` in `10..15`), adds `4` more silent `Network(1.3)` causes in `6..9` after the first decay window (`+160,000 s`), and after the second decay window (`+320,000 s`) inserts `6` new `Network(10.0)` causes (`0..5`) and revives the `10` expired `Network` causes (`6..15`) to `e = 10.0`.
     - **Result:** One single plane (`Network`, capped at `PER_PLANE_LOG_CAP = 2.15` -> `R1`) occupies **all `16 / 16` live `cause_ring` slots** (`py_cause_ring_per_plane = {'network': 16}`!). When a full **4-plane APT** (`Static(5.4)` + `Memory(8.0)` + `Kernel(5.0)` + `Deception(8.5, verified_trap=True)`) subsequently executes on the entity, every single APT cause has `e <= 10.0` and is **silently dropped by fail-closed 16-slot saturation**, permanently blinding the engine to **`R1` (`log_e = 2.1500`, `planes = ['network']`)** in **both** live Python and live compiled Rust! *(Note: clean 3-plane 16-slot saturation in Part B properly stayed fail-closed.)*
  2. **`enforce_plane_quota` Weak-Move Priority Inversion (`L5B_02`):** When a cause upgrades across planes (`old_plane != plane`), `merge_plane_with_tmask` unconditionally writes the moving slot onto `plane` and calls `enforce_plane_quota(plane, keep_idx, ts_ns)` (`efuse.rs:627, 718-750`, `hearth_mesh.py:812, 732-753`). Because `enforce_plane_quota` unconditionally skips `keep_idx` without comparing `e_clamped > victim_eff`, a tiny **`e = 1.4`** cause moving from `Kernel(1.3) -> Network(1.4)` into a full 6-slot `Network` plane **evicts an arbitrarily strong live slot (`N1(4.6, Lateral)` or even `e = 50.0`)**!
     - In `L5B_02`, a live `R3` entity (`Static(5.4, ExfilC2)` + `Network[N1(4.6, Lateral), N2..N6(4.7, ExfilC2)]`, `log_e = 3.7540`, `tactics = 2`) receives ONE weak move `Kernel(1.3, Recon) -> Network(1.4, Recon)`. `enforce_plane_quota` keeps `1.4` and evicts `N1(4.6, Lateral)`, wiping `Tactic::Lateral` and **downgrading the live `R3` threat to `R2` (`log_e = 3.2340`, `tactics = 1`)** in **both** Rust and Python!
- **Root-Cause Fix:**
  - Treat an expired `found_idx` (`live_eff <= 1.05`) identically to a brand-new cause (clear the expired slot first and fall through to the canonical per-plane quota + priority-protected insertion path, NEVER reviving in-place past `MAX_SLOTS_PER_PLANE`).
  - On cross-plane move (`old_plane != plane`) when `plane` already holds `MAX_SLOTS_PER_PLANE` live slots: check `e_clamped > dest_plane_victim_eff` **before** moving; if `e_clamped <= dest_plane_victim_eff`, clear `found_idx` (fail closed on the weaker move) rather than evicting a stronger slot on `plane`, and in `enforce_plane_quota` loop `while live > MAX_SLOTS_PER_PLANE` without exempting a weaker `keep_idx`.
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5b_harness.py` (`L5B_01`, `L5B_02`).

---

### RC-23 — Live `hearthd` `Kind::Exec`-Only Provenance Filter Discards `E_sys` & `BenignRole` on All Non-`Exec` Cards, Re-Opening `gnome-shell` `R3` Lockout
- **Severity:** `HIGH`
- **Citations:**
  - `HearthAV/core/bins/hearthd/src/service.rs:1555-1567` (contrast with `HearthAV/core/bins/hearthd/src/wall.rs:608-611`)
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:1298-1368`
- **Code Defect:**
  `H10` fixed `RC-15`'s target-file spoof by adding `.filter(|ev| ev.kind == Kind::Exec && ev.reason == Reason::None)` to `service.rs:1557-1559`, **without** caching the resolved `verified_pkg_path` across frames (unlike `HearthWall`, which calls `engine.exec_provenance(&e, path)` on every `Kind::Exec` in `wall.rs:610`).
  - When a critical `E_sys` process like `/usr/bin/gnome-shell` (PID `2100`), `/usr/bin/pipewire`, `/usr/bin/Xorg`, or a benign role like `/usr/bin/dpkg` / `/usr/bin/cargo` executes via `Kind::Exec && Reason::None`, `pipeline.feed_with_context(&frame, ...)` emits **`cards = []`** (`0` cards), so the `for c in cards` loop runs `0` times and **`verified_pkg_path` is discarded**.
  - Every subsequent non-`Exec` card (`sensor.memory_execution` on `Kind::Rwx`/`Mprotect`/`AnonExec`, `sensor.persistence_write` on `Kind::Write`, `sensor.document_burst` on `Kind::Open`/`Write`, `fw.feed` on `Kind::Connect`/`Sendmsg`) has `ev.kind != Kind::Exec`, so `service.rs:1567` passes **`verified_pkg_path = None`** into `mesh.ingest_fusion_card_with_path`!
  - In `L5B_09`, feeding real 128-byte V2 `hearth_abi::Event` frames through live compiled `hearth_fusion::Pipeline` + `MeshEngine` under `service.rs:1555-1567` (`Kind::Exec` for `/usr/bin/gnome-shell` PID `2100` -> `0` cards; then `Kind::Rwx` + `Kind::Connect(Reason::Feed)` -> `['sensor.memory_execution', 'fusion.major', 'fw.feed']`) triggered **`R3` (`mesh.r3_corroborated_stasis`) `E_sys` containment lockout** on `/usr/bin/gnome-shell`!
- **Root-Cause Fix:** Register verified executing-binary provenance on **every** `Kind::Exec && Reason::None` frame via a bounded `(pid, start_ns) -> BenignRole` (or lineage-cached exec role) API on `MeshEngine` (e.g., `mesh.register_exec_role(ev.pid, ev.start, path)` called unconditionally on `Kind::Exec && Reason::None` before `for c in cards`, mirroring `wall.rs:610`), and consult that cached exec role inside `ingest_fusion_card_with_path` for non-target-file rules!
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5b_harness.py` (`L5B_09`).

---

### RC-24 — `cold` (`192`) vs `pid_index_cold` (`512`) Capacity Mismatch Strips `is_synthetic = true` (`R3 -> R1` APT Evasion & Bare-PID Reuse Taint) + 32-Bit `start_ns` Synthetic Key Truncation Collision (`4.295 s`)
- **Severity:** `HIGH`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:674, 704-716, 1203-1213`
  - `HearthAV/src/monitoring/hearth_mesh.py:640, 661-675, 1197-1206`
- **Code Defects (all 3 parts verified live in BOTH Rust and Python in `L5B_04`):**
  1. **Synthetic Flag Erasure (`MAX_PID_INDEX_COLD = 512 > MAX_COLD_ENTITIES = 192`):** When an unattributed `(pid, start_ns, lineage_id = 0)` process enters `cold` (`cap = 192`) and `pid_index_cold` (`cap = 512`), `205` unrelated cold entities evict its `EntityState` from `cold` while `pid_index_cold` still caches `(pid, start_ns) -> synth`. On the next unattributed observation, `resolve_entity_key` hits `pid_index_cold` (`mod.rs:709-710`, `hearth_mesh.py:666-669`) and returns **`(synth, is_synth = false)`**. `take_or_create_entity` then creates a brand-new `EntityState` with **`is_synthetic = false`**!
     - **Impact A — Real APT Evasion (`R3 -> R1`):** `HearthMem` reports `Memory(6.0)` on `(pid=61401, start=6141, lineage=0)` -> latched with `is_synthetic = false`. When `hearthd` reports `Static(5.4)` with real `lineage_id = 604001`, `resolve_entity_key` checks `if synth_ent.is_synthetic` -> **`false`** -> **skips `merge_entity_into`**, dropping `Memory(6.0)` completely so the 2-plane APT evades **`R3` (`3.9982`) down to `R1` (`log_e = 1.6864`, `planes = ['static']`)**!
     - **Impact B — `UNVERIFIED_PID_TTL_NS` (`3 s`) Permanently Disabled:** On bare PID `(pid=61402, start=0, lineage=0)`, `is_synthetic = false` disables line 1206 (`&& ent.is_synthetic`). An unrelated innocent process reusing PID `61402` **1 hour later (`3600 s >> 3 s`)** inherits `Memory(6.0)` and suffers **false `R3` (`log_e = 3.8458`, `planes = ['memory', 'static']`)**! *(Note also: resetting a latched bare PID on line 1211 leaves a stale `(pid, 0)` mapping in `pid_index_latch`.)*
  2. **32-Bit `start_ns` Truncation Collision (`4.294967296 s`):** `synth = (pid << 32) ^ (start_ns & 0xFFFF_FFFF) ^ 0x5A5A_0001` (`mod.rs:713`, `hearth_mesh.py:670`) discards the upper 32 bits of nanosecond `start_ns`. Two distinct processes reusing PID `61403` whose nanosecond kernel `start_ns` differ by `2^32 ns = 4.295 s` (`10*SEC` vs `10*SEC + 2^32`) hash to the **exact same `synth` key**, leaking `Memory(6.0)` across process generations into **false `R3` (`log_e = 3.8803`)**!
- **Root-Cause Fix:**
  - Identify synthetic keys structurally via a dedicated reserved namespace tag (e.g., `0x5000_0000_0000_0000 | (splitmix64(pid, start_ns) & 0x0FFF_FFFF_FFFF_FFFF)` using full 64-bit `start_ns` with zero 32-bit truncation), and set `is_synth = is_synthetic_key(existing)` on `pid_index_*` hits!
  - Prune `(obs.pid, 0)` from `pid_index_latch` when `UNVERIFIED_PID_TTL_NS` resets an expired bare-PID entity.
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5b_harness.py` (`L5B_04`).

---

### RC-25 — `third_plane_compromise` Omits `is_new_plane` Check, Destroying Benign-Role Discounting on Pure 2-Plane Benign Workloads (False `R3` on `firefox` in `Adaptive` & `borg` in `Strict`)
- **Severity:** `HIGH`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:1234-1246`
  - `HearthAV/src/monitoring/hearth_mesh.py:1219-1234`
- **Mathematical / Code Defect:**
  `H10` fixed `RC-17` by defining `third_plane_compromise = pre_planes >= 2 && e_raw >= 3.5` (`mod.rs:1238`, `hearth_mesh.py:1224`), intending to break benign-role discounting when a **3rd orthogonal plane** arrives on an already 2-plane entity (as documented in `efuse.rs:164`). However, the condition **never checks whether `obs.plane` is actually a new (not-yet-active) plane** (`(pre_active_mask & obs.plane.bit()) == 0` in Rust / `obs.plane not in pre_active` in Python)!
  - Consequently, on any benign process operating across **only 2 planes**, every subsequent observation on **either of its existing 2 planes** with `e_raw >= 3.5` triggers `third_plane_compromise = true` and **abolishes benign discounting completely**:
    - **Benign `/usr/bin/firefox` (`Browser`, `Adaptive` mode, `L5B_10`):** Round 1 (`Memory(4.8) + Network(4.8)`) stays safely at **`R1` (`2.4279`)**. Round 2 on the **exact same 2 planes** (`Memory(4.8) + Network(4.8)`, `0` third plane!) triggers `third_plane_compromise` on both planes -> **false `R3` (`mesh.r3_corroborated_stasis`, `log_e = 3.6572`)** in **both** Rust and Python!
    - **Benign `/usr/bin/borg` (`Backup`, `Strict` mode, `L5B_10`):** Round 1 (`Static(3.8) + Kernel(4.4)`) stays safely at **`R1` (`1.6101`)**. Round 2 on the **exact same 2 planes** (`Static(3.8) + Kernel(4.4)`, `0` third plane!) triggers `third_plane_compromise` -> **false `R3` (`mesh.r3_corroborated_stasis`, `log_e = 3.3366`)** in **both** Rust and Python!
- **Root-Cause Fix:** Require `is_new_plane` on `third_plane_compromise`:
  - Rust: `let third_plane_compromise = pre_planes >= 2 && (pre_active_mask & obs.plane.bit()) == 0 && e_raw >= 3.5;`
  - Python: `third_plane_compromise = pre_planes >= 2 and (obs.plane not in pre_active) and e_raw >= 3.5`
  *(Preserves 100% of 3-plane compromise detection in `L5_10` and `L5B_12`, while eliminating false `R3` lockouts on 2-plane benign workloads!)*
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5b_harness.py` (`L5B_10`).

---

### RC-26 — Post-`R5` `hard_integrity_frozen` Split-Brain in `hearthd::maybe_recover_degraded` & `monitor.py` Unconditionally Resumes `Pipeline` / `Profile` / `HearthImmune` Online Learning
- **Severity:** `HIGH`
- **Citations:**
  - `HearthAV/core/bins/hearthd/src/service.rs:518-519`
  - `HearthAV/src/monitoring/monitor.py:1166-1167, 1312`
- **Code Defects (verified in `L5B_08`):**
  While `H10` properly hardened `MeshEngine::resume_learning()` to preserve `hard_integrity_frozen` until operator `force_resume_after_integrity_reset()`, **neither live daemon caller gates its own online learner on `mesh.learning_frozen()`**:
  1. **`hearthd` (`service.rs:518-519`):** `Host::maybe_recover_degraded` calls `pipeline.resume_learning();` unconditionally on line `518` **before** `mesh.resume_learning();` on line `519`, never checking `if !mesh.learning_frozen()`. Sixty seconds after an `R5` kernel compromise (`coverage.cross_view` / `protect.rogue_bpf`), `mesh.learning_frozen()` stays `true` while **`pipeline` silently resumes online baseline adaptation**!
  2. **`monitor.py` (`monitor.py:1166-1167, 1312`):** `self.profile.pause(bool(unhealthy or recovering))` unpauses `self.profile` (and therefore sets `allow_adapt = True` in `HearthImmune::assess_telemetry` at line `1312`) as soon as `unhealthy` and `recovering` clear — even while `self.mesh.learning_frozen` remains `True` (`live_sim_mesh_still_frozen = True`, `live_sim_profile_still_paused = False` in `L5B_08`)!
- **Root-Cause Fix:**
  - In `service.rs:518-520`: call `mesh.resume_learning();` first, and call `if !mesh.learning_frozen() { pipeline.resume_learning(); }`.
  - In `monitor.py:1166-1167, 1312`: call `hearth_mesh.sync_learning_state(self.mesh, bool(unhealthy or recovering))` first, then `self.profile.pause(bool(unhealthy or recovering or self.mesh.learning_frozen))` (and also include `and not self.mesh.learning_frozen` in `allow_adapt` on line `1312`).
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5b_harness.py` (`L5B_08`).

---

### RC-27 — `resolve_entity_key(obs, raw_ts)` & `merge_entity_into` Drop `src.last_seen_ns`, Allowing Backward-Timestamp Resurrection of 10-Day-Old Expired Synthetic Evidence to False `R3`
- **Severity:** `MEDIUM`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:534-574, 676-689, 1184`
  - `HearthAV/src/monitoring/hearth_mesh.py:559-578, 642-649, 1184`
- **Code Defect (verified in `L5B_03` Part B):**
  `ingest()` invokes `resolve_entity_key(obs, raw_ts)` using unclamped `raw_ts`, and `merge_entity_into` evaluates `src`'s planes and `cause_ring` slots at `raw_ts` without advancing `dst.last_seen_ns = dst.last_seen_ns.max(src.last_seen_ns)`.
  - In `L5B_03`, synthetic entity `(pid=61304, start=6134)` records `Memory(5.0)` at `t0`, then advances its own clock to `t0 + 10 days` via an unkeyed `Kernel(1.3, cause_key=0)` (`Memory(5.0)` is completely decayed/dead at `1.0`, `R0`). When an out-of-order / delayed `Static(5.0)` carrying `lineage_id = 603004` arrives with backward `ts_ns = t0`, `resolve_entity_key` creates `target` at `last_seen_ns = t0`, evaluates `synth_ent`'s 10-day-old `Memory(5.0)` at `t0` (resurrecting it to `5.0`!), and fires a false **`R3` (`mesh.r3_corroborated_stasis`, `log_e = 4.0012`, `planes = ['memory', 'static']`)** in **both** Rust and Python!
- **Root-Cause Fix:** Inside `resolve_entity_key` / `merge_entity_into`, compute `merge_ts = raw_ts.max(synth_ent.last_seen_ns).max(target.last_seen_ns).max(1)`, set `target.last_seen_ns = merge_ts`, and evaluate `synth_ent`'s evidence and `target.compute_fusion` strictly at `merge_ts` (matching per-entity monotonicity).
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5b_harness.py` (`L5B_03`).

---

## 5. What Held Up Strongly in `H10` (Verified Passing Controls)

1. **100% Rust `<->` Python Parity (`62 / 62 EQ` across Rounds 1, 2, 3):** Zero precision, tie-break, or state divergences anywhere across all 28 Law 4 + 18 Law 5 + 16 Law 5b probes.
2. **`pid_index_latch` Per-Lineage (`<= 16`) & Global (`<= 256`) Bounds (`L5B_05` — PASS, `EQ`):** Under a 24-lineage / 480-PID interleaved fork storm, both Python (`len == 256`) and compiled Rust (`pigeonhole_pinned_hits == 256`) strictly enforced `<= 256` global cap, `<= 16` per-lineage cap (`0/16` oldest evicted PIDs remained), and protected `64/64` tier-3 canary PIDs.
3. **`merge_entity_into` Multi-Slot, Unkeyed Plane & Cooldown Preservation (`L5B_06` — PASS, `EQ`):** All 3 keyed `cause_ring` slots (zero double-counting), unkeyed `Deception` plane + tactics, and `last_cue_ts[MemInspect]` `10 s` cooldown cleanly survived synthetic->lineage merge.
4. **`VoiGovernor` Unified Pool & Emergency Reserve Floor (`L5B_07` — PASS, `EQ`):** After a 40s Battery normal storm drained `tokens` to the `2.0` floor, sudden `WallEgressHold` AND `FreezeLearners` were BOTH immediately admitted; AC `6.0` floor admitted `6/6` immediate crisis bursts; and a 10-minute `Strict` mixed storm obeyed `<= 21 wakes/min` (`229 / 229` total wakes across `40 s + 600 s`).
5. **Per-Entity Clock Isolation & Cross-Clock `Spawn` (`L5B_03` Part A — PASS, `EQ`):** Entity B jumping `+10 days` ahead did not decay Entity A, and cross-clock `Spawn` preserved parent's exact tactics without injection.
6. **Python `dispatch_monitor_signal` Hardening (`L5B_09` Part B — PASS):** `context={"pid": True}` rejected (`mesh.none`, skipped), `protect.denied` with `context={"exe": "/usr/sbin/hearthd"}` blocked from latching `E_sys`, and valid `context={"exe": "/usr/bin/dpkg"}` on `sensor.persistence_write` properly applied `pkg` discount (`log_e = 0.6471`). *(Minor note: `hearth_mesh.py:1434` still checks `rule_id == "adaptive.process"`, which has no branch in `observation_from_alert`.)*
7. **Unseen Multi-Plane APTs (`L5B_11`–`L5B_13` — `3 / 3 PASS`, `3 / 3 EQ`):** Compromised `Build` (`cargo`/`cmake` RWX+C2 -> `R4`, `5.9608`), compromised `Backup` (`restic` 3-plane -> `R3`, `4.5427`), and cross-PID `Clipboard + InboundSrv + Deception` chain (`R4`, `5.9523`, `cue.wall_watch_ioc` + `cue.mem_inspect`) all detected cleanly.
8. **Unseen Realistic Benign Workloads in `Strict` Mode (`L5B_14`–`L5B_16` — `3 / 3 PASS`, `3 / 3 EQ`):** `cmake+ninja+gcc` (`R0`), `borg+gpg` (`R1`), and `gnome-shell+pipewire` `E_sys` burst (`R2`, `mesh.esys_advisory_only`, `fixed_memory_bytes = 510,464 B <= 524,288 B`) produced zero `R3+` lockouts when roles were supplied directly.

---

## 6. Read-Only Authority Verification

Verified zero modifications to `HearthAV/` and all non-`redteam/` paths (`git status --short HearthAV/` is completely empty). All Law 5b audit deliverables reside strictly inside `research/hearthmesh_v1/redteam/`:
- `research/hearthmesh_v1/redteam/rt_law5b_harness.py`
- `research/hearthmesh_v1/redteam/rt_law5b_results.json`
- `research/hearthmesh_v1/redteam/H10_LAW5B_AUDIT.md`
