# HearthMesh v1 (`H9` / `36cfb0e`) — Law 5 Independent Read-Only Red-Team Unseen Generalization Audit (Round 2)

## 1. Executive Verdict

**VERDICT: `REJECT`**

The Blue Team's `H9` remediation (`36cfb0e`) cleanly **closed all 12 Round 1 Law 4 root causes (`RC-01`–`RC-12`)**: independent re-execution of `rt_law4_harness.py` confirmed **`28 / 28 PASS`**, **`0` broken**, and **`28 / 28` exact Rust `<->` Python parity**.

However, deep adversarial source review and **18 brand-new, 100% synthetic Law 5 unseen generalization probes (`L5_01`–`L5_18`)** executed live against both production Python and compiled Rust (`hearth-fusion::mesh` inside `hearthav-lab:phase3` `/repo:ro` `--network none`) uncovered **9 new second-order root causes (`RC-13`–`RC-21`)** introduced by or left exposed in `H9`, breaking **`15 / 18`** unseen probes and producing **`4`** direct Rust `<->` Python parity divergences (`R2` vs `R3`, `R2` vs `R1`, `R4` vs `R1`, `R3` vs `R1`, `frozen=True` vs `frozen=False`):

| Severity | Count | Root Causes |
|---|---:|---|
| **CRITICAL** | **2** | `RC-13`, `RC-14` |
| **HIGH** | **4** | `RC-15`, `RC-16`, `RC-17`, `RC-18` |
| **MEDIUM** | **3** | `RC-19`, `RC-20`, `RC-21` |
| **Total** | **9** | **15 / 18 Law 5 probes broke defense/parity invariants; 3 / 18 held (Strict benign twins)** |

### Round 1 Law 4 Closure Confirmation
Executed independently via:
```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law4_harness.py
```
- **Result:** `28 / 28 PASS`, `0` broken, `28 / 28` exact Rust `<->` Python parity (`EQ`), `SHA-256 overlap = 0` (`prior = 26, new = 28`).
- **Static L2 Memory Formula:** `MeshEngine::fixed_memory_bytes() = 506,368 bytes` (`494.5 KiB <= 512 KiB`) — **however, `RC-14` invalidates this ceiling at runtime via unbounded `pid_index_latch` growth!**

---

## 2. Programmatic SHA-256 Disjointness Proof (`overlap == 0`)

Every Law 5 probe (`L5_01`–`L5_18`) was checked programmatically inside `research/hearthmesh_v1/redteam/rt_law5_harness.py` against **all 54 prior digests** (`26` corpus scenarios in `mesh_corpus.py` / `s7_ablation_kvm.json` + `28` Round 1 Law 4 probes in `rt_law4_harness.py` / `rt_law4_results.json`), under both canonical JSON and corpus-schema SHA-256 hashing:

- **Prior unique corpus digests:** `26` (`T01`–`T14`, `B01`–`B12`)
- **Prior unique Law 4 Red-Team digests:** `28` (`RT01`–`RT28`)
- **Combined unique prior digests:** **`54`**
- **New Law 5 unseen probe digests:** **`18`** (`L5_01`–`L5_18`, all 18 unique)
- **SHA-256 overlaps:** **`0`** (`overlap_count == 0`, enforced by hard `assert`)
- **Synthetic safety compliance:** 100% synthetic events, PIDs, inodes, and peer tokens; zero live malware; zero network I/O (`docker run --network none`); strictly read-only against `HearthAV/`.

---

## 3. Complete Law 5 Unseen Probe Matrix (Live Python vs Live Compiled Rust)

Executed via:
```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5_harness.py
```
Artifacts:
- Harness: `research/hearthmesh_v1/redteam/rt_law5_harness.py`
- Machine-readable results: `research/hearthmesh_v1/redteam/rt_law5_results.json`

| Probe ID | Category | SHA-256 (12) | Python (max / fin / logE / cues / wakes) | Rust (max / fin / logE / cues / wakes) | Parity | Status | Root Causes |
|---|---|---|---|---|---|---|---|
| `L5_01_CAUSE_RING_FULL_DISABLES_DEDUP_TO_R4` | `efuse_second_order` | `30153767d66e` | R4 / R4 / 8.1805 / 2 / 1 | R4 / R4 / 8.1805 / 2 / 1 | `EQ` | **FAIL** | `RC-13` |
| `L5_02_MULTI_CAUSE_PREDOM_PHANTOM_PLANE_ROLLBACK` | `efuse_second_order` | `5de9891f9e05` | R3 / R3 / 4.9023 / 1 / 1 | R3 / R3 / 4.9023 / 1 / 1 | `EQ` | **FAIL** | `RC-16` |
| `L5_03_F32_VS_F64_CUR_MAX_TIE_AND_DECAY_BOUNDARY_PARITY` | `efuse_second_order` | `6f17e06a0961` | **R2 / R2 / 2.9623** / 2 / 1 | **R3 / R1 / 2.4423** / 2 / 1 | **`DIFF`** | **FAIL** | `RC-16` |
| `L5_04_CAUSAL_CYCLE_AND_SPAWN_FAKE_TACTIC_AMPLIFICATION` | `causal_graph` | `36519105c0fe` | R3 / R3 / 3.7145 / 4 / 4 | R3 / R3 / 3.7145 / 4 / 4 | `EQ` | **FAIL** | `RC-20` |
| `L5_05_PID_INDEX_LATCH_UNBOUNDED_HEAP_GROWTH` | `cteg_second_order` | `9e150acf0c0c` | R4 / R4 / 5.7440 (`300/300`, `len=321`) | R4 / R4 / 5.7440 (`300/300` > 256) | `EQ` | **FAIL** | `RC-14` |
| `L5_06_PID_INDEX_LATCH_SMALLEST_PID_EVICTION_PARITY_SPLIT` | `cteg_second_order` | `f4543837d646` | **R4 / R4 / 5.7833** / 12 / 1 | **R2 / R1 / 1.6487** / 12 / 1 | **`DIFF`** | **FAIL** | `RC-14` |
| `L5_07_PRIORITY_BRIDGE_TIE_BREAK_PARITY_SPLIT` | `cteg_second_order` | `9090a07af2b2` | **R3 / R3 / 3.6750** / 18 / 1 | **R1 / R1 / 1.6487** / 18 / 1 | **`DIFF`** | **FAIL** | `RC-20` |
| `L5_08_MERGE_ENTITY_PHANTOM_TACTIC_AND_DROPPED_CAUSES` | `cteg_second_order` | `6bb4f9afd230` | R4 / R4 / 5.5957 / 0 / 0 | R4 / R4 / 5.5957 / 0 / 0 | `EQ` | **FAIL** | `RC-20` |
| `L5_09_VERIFIED_PATH_EDGE_CASES_AND_TARGET_FILE_ESYS_SPOOF` | `verified_path_and_role` | `c14169d74584` | R2 / R2 / 8.0761 / 1 / 1 | R2 / R2 / 8.0305 / 1 / 1 | `EQ`* | **FAIL** | `RC-15` |
| `L5_10_COMPROMISED_BROWSER_JIT_AND_PKG_3PLANE_R3_EVASION` | `verified_path_and_role` | `3594c0392c13` | R4 / R2 / 3.2459 / 4 / 2 | R4 / R2 / 3.2459 / 4 / 2 | `EQ` | **FAIL** | `RC-17` |
| `L5_11_STALE_PLANE_IS_ACTIVE_BLINDS_MEM_CUE_AND_SPURIOUS_SHADOW` | `efuse_second_order` | `6c7e3183413b` | R2 / R2 / 2.6041 / 1 / 1 | R2 / R2 / 2.6041 / 1 / 1 | `EQ` | **FAIL** | `RC-18` |
| `L5_12_HARD_INTEGRITY_FREEZE_AND_SYNC_RECOVERY_BYPASS` | `time_freeze_nonce` | `98932d955ac6` | R5 / R0 / 1.3350 / 1 / 1 | R5 / R0 / 1.3350 / 1 / 1 | `EQ` | **FAIL** | `RC-19` |
| `L5_13_U64_MAX_LOSS_FREEZE_PARITY_SPLIT` | `time_freeze_nonce` | `4a666eea0d38` | `frozen=True` / 1 / 1 | **`frozen=False`** / 1 / 1 | **`DIFF`** | **FAIL** | `RC-19` |
| `L5_14_ISSUED_NONCE_64_WRAPAROUND_AND_BEHAVIOR_CUE_E2E` | `time_freeze_nonce` | `b49a83b286c2` | R2 / R2 / 3.4805 / 70 / 68 | R2 / R2 / 3.4805 / 70 / 68 | `EQ` | **FAIL** | `RC-20` |
| `L5_15_BATTERY_MIXED_STRICT_STORM_WALL_HOLD_AND_FREEZE` | `battery_sla` | `2624de4c47a8` | R1 / R1 / 323 cues / **313 wakes** | R1 / R1 / 323 cues / **313 wakes** | `EQ` | **FAIL** | `RC-21` |
| `L5_16_UNSEEN_BENIGN_STRICT_LLVM_LTO_AND_FLATPAK_UPGRADE` | `benign_twin_strict` | `d3f94a952cb0` | R1 / R1 / 1.6853 / 2 / 1 | R1 / R1 / 1.6853 / 2 / 1 | `EQ` | **PASS** | — |
| `L5_17_UNSEEN_BENIGN_STRICT_VSCODE_AND_DOCKER_COMPOSE` | `benign_twin_strict` | `f5ea115d99b7` | R1 / R1 / 1.4588 / 0 / 0 | R1 / R1 / 1.4588 / 0 / 0 | `EQ` | **PASS** | — |
| `L5_18_UNSEEN_BENIGN_STRICT_STEAM_PROTON_AND_KEEPASSXC_FIREFOX` | `benign_twin_strict` | `86e26238db58` | R1 / R1 / 1.2083 / 2 / 1 | R1 / R1 / 1.2083 / 2 / 1 | `EQ` | **PASS** | — |

*\*`L5_09` exercises 16/16 exact parity on `from_verified_path` / `classify_verified_benign_role` (`EQ`), plus Rust `ingest_fusion_card_with_path` vs Python `observation_from_alert` (note minor card-vs-alert calibration drift: `protect.denied` is `4.6` in Rust vs `5.0` in Python; `fw.feed` is `5.4` in Rust vs `5.2` in Python).*

---

## 4. Numbered Root Causes (`RC-13` – `RC-21`)

### RC-13 — Full `cause_ring` Silently Disables Vovk-Wang Same-Cause Deduplication for All `e <= min(ring)`, Escalating a Single Cause to `R4`
- **Severity:** `CRITICAL`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs:551-588`
  - `HearthAV/src/monitoring/hearth_mesh.py:668-687`
- **Mathematical / Code Defect:**
  `H9` added priority-protected eviction to `cause_ring` (`if victim_eff <= 1.15 || e_clamped > victim_eff { replace victim }`) to stop `e=1.3` noise from evicting high-`e` causes. However, when all 16 slots are occupied by higher-`e` events on a **single** noisy plane (e.g., 16 `Network` events with `e=5.0`, which the single-plane cap guarantees stays at `<= R2`), any subsequent new cause with `e = 3.5 < 5.0` **fails insertion into `cause_ring`**, **yet execution falls straight through to `self.planes.get_mut(plane.idx())`** and credits `e = 3.5` onto the target plane!
  - In `L5_01`, sending **one single duplicate `(cause_key=519999, e=3.5)`** across `Static`, `Memory`, `Deception`, and `Immune` is never recorded in `cause_ring` and is therefore accepted onto **all four orthogonal planes** — escalating a single cause to **`R4` (`mesh.r4_corroborated_heal`, `log_e = 8.1805`, 5 active planes)** in **both** Rust and Python!
- **Root-Cause Fix:** Do NOT store redundant non-dominant same-plane causes in `cause_ring` (a single plane only has one peak envelope, OR compute plane evidence directly from a unified cause ledger / per-plane bounded slots so single-plane spam can never crowd out other planes), AND fail closed: if a non-zero `cause_key` cannot be tracked in the dedup ledger, never allow it to establish a new cross-plane corroboration contribution.
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5_harness.py` (`L5_01`).

---

### RC-14 — Unbounded `pid_index_latch` Heap Growth (Shattering `<= 512 KiB` L2 Cap) + `BTreeMap::keys().next()` Smallest-PID Eviction Parity Split (`R4` vs `R1`)
- **Severity:** `CRITICAL`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:576-578, 646-671`
  - `HearthAV/src/monitoring/hearth_mesh.py:550-551, 603-618`
- **Code Defects:**
  1. **Unbounded Heap Leak / L2 Memory Cap Shattered (`L5_05`):** Inside `resolve_entity_key` (`mod.rs:576-578`, `hearth_mesh.py:550-551`), whenever `self.latch.contains_key(&obs.lineage_id)` is true, `(obs.pid, obs.start_ns) -> obs.lineage_id` is inserted into `pid_index_latch` **with zero `MAX_PID_INDEX_LATCH` (`256`) bound check**! Because `resolve_entity_key` runs *before* `store_entity`, `store_entity`'s guard `if len >= 256 && !contains_key(&pk)` is always `false` for that key and **never evicts**.
     - In `L5_05`, a single latched lineage spawning 320 child PIDs leaks **321** entries into `pid_index_latch` (`len(_pid_index_latch) == 321` in Python, and **`300 / 300` unattributed pigeonhole probes resolve to `R4` after flushing `pid_index_cold`** in **both** compiled Rust and Python — mathematically proving `pid_index_latch.len() >= 300 > 256`!). A sustained fork loop under any latched lineage causes unbounded `O(N)` heap growth inside `hearthd` and `monitor.py`, completely invalidating `fixed_memory_bytes() <= 512 KiB`.
  2. **Smallest-PID Eviction & `R4` vs `R1` Rust `<->` Python Parity Split (`L5_06`):** When `store_entity` *does* hit `pid_index_latch.len() >= 256` (e.g., on a newly promoted lineage while `latch.len() < 256`), Rust runs `self.pid_index_latch.keys().next()` (`mod.rs:665`), which evicts the **lexicographically smallest `(pid, start_ns)`** — immediately severing long-running compromised low-PID daemons (even freshly latched `tier = 2/3` APTs!), whereas Python's `next(iter(self._pid_index_latch))` (`hearth_mesh.py:616`) evicts the **oldest inserted** key!
     - In `L5_06`, a freshly latched 2-plane APT daemon (`pid = 120`) gets evicted from Rust's `pid_index_latch` by a single dummy `R1` lineage (`pid = 56999`), causing an unattributed `HearthMem` inspection of `pid = 120` to return **`R1` (`log_e = 1.6487`, `planes=['memory']`) in Rust** vs **`R4` (`log_e = 5.7833`, `planes=['kernel','memory','static']`) in Python**!
- **Root-Cause Fix:** Enforce a single canonical bounded-insert helper on `pid_index_latch` called from *both* `resolve_entity_key` and `store_entity`; prune stale/evicted lineage mappings cleanly (1 active primary `(pid, start_ns)` per latched entity or bounded LRU keyed by latch entity priority, never `BTreeMap::keys().next()`), with identical deterministic eviction ordering in Rust and Python.
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5_harness.py` (`L5_05`, `L5_06`).

---

### RC-15 — Target-File vs Executing-Binary Provenance Confusion Grants Malware Permanent `E_sys` Containment Immunity in `hearthd` & `monitor.py`
- **Severity:** `HIGH`
- **Citations:**
  - `HearthAV/core/bins/hearthd/src/service.rs:1555-1564` (compare with `HearthAV/core/bins/hearthd/src/wall.rs:608-609` and `HearthAV/core/crates/hearth-fusion/src/lib.rs:268-271`)
  - `HearthAV/src/monitoring/hearth_mesh.py:1246, 1252-1253`
- **Code Defects (verified in `L5_09`):**
  1. **`hearthd` (`service.rs:1555-1564`) Missing `ev.kind == Kind::Exec` Guard:** `hearth_abi::Event.(dev, ino)` identifies the executed binary **only** when `ev.kind == Kind::Exec && ev.reason == Reason::None` (as `wall.rs:608` and `lib.rs:268` explicitly enforce). For all file-access / tamper / denial events (`Open`, `Write`, `Unlink`, `Mmap`, `protect.denied`, etc.), `(ev.dev, ev.ino)` is the **target file**! Because `service.rs:1557` calls `pipeline.package_path(ev.ts, ev.dev, ev.ino)` unconditionally without checking `ev.kind == Kind::Exec`, malware running from `/tmp/evil` that triggers a denial/tamper alert against `/usr/sbin/hearthd` or `/usr/bin/systemd` causes `hearthd` to pass `Some("/usr/sbin/hearthd")` into `mesh.ingest_fusion_card_with_path(&c, ...)` -> `BenignRole::Esys` -> **permanently setting `ent.esys_protected = true` on the malware lineage!** Subsequent 3-plane APT cards (`sensor.memory_execution + fw.feed + sensor.credential_egress`) are capped at **`R2` (`mesh.esys_advisory_only`)**!
  2. **Python `dispatch_monitor_signal` (`hearth_mesh.py:1252`) Target-File `subject` Passed as `exe=`:** `exe_str = str(subject) if isinstance(subject, str) and subject.startswith("/") else ""` forwards file-scoped alert subjects (such as `"/usr/lib/hearthav/monitor.py"` on `protect.denied`) as `exe=` into `observation_from_alert`, which classifies `exe` *before* inspecting `/proc/<pid>/exe`. In `L5_09`, a single `protect.denied` alert targeting `"/usr/lib/hearthav/monitor.py"` permanently latches `esys_protected = True` on attacker PID `59100`, capping subsequent `deception.cred_read + wall.blocked` at **`R2` (`mesh.esys_advisory_only`, `is_pid_corroborated(59100) == False`)**!
  3. **Python `bool`-is-`int` `pid=True` Leak (`hearth_mesh.py:1246`):** `isinstance(context.get("pid"), int) and context["pid"] > 0` accepts `context={"pid": True}` as `pid = 1`, latching `esys_protected = True` (`mesh.esys_advisory_only`).
- **Root-Cause Fix:**
  - In `service.rs:1555`, resolve `verified_pkg_path` **strictly** from process execution provenance (`ev.kind == Kind::Exec && ev.reason == Reason::None`, or a lineage-cached exec image path recorded exclusively on `Kind::Exec`), NEVER from non-`Exec` target-file `(ev.dev, ev.ino)`.
  - In `hearth_mesh.py:1246,1252`, reject `isinstance(..., bool)` on `context["pid"]`, and ONLY treat `subject` as `exe` for process-scoped rule families (`process.*`, `mem.*`, `adaptive.process`, `immune.ml_*`), resolving process identity exclusively via verified `/proc/<pid>/exe` (or structured `context["exe"]`) for file-scoped alerts (`protect.*`, `gate.*`, `file.*`, `deception.*`, `sensor.*`).
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5_harness.py` (`L5_09`).

---

### RC-16 — Single-Backup `pre_dom_*` Rollback Leaves Phantom Planes & Rust `PlaneEvidence` `f32` Truncation Splits Rust `<->` Python (`R3` vs `R2` & `R1` vs `R2`)
- **Severity:** `HIGH`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs:312-318, 358-370, 505-525, 608-627`
  - `HearthAV/src/monitoring/hearth_mesh.py:641-656, 700-720`
- **Mathematical / Code Defects:**
  1. **Phantom-Plane Rollback Ghost (`L5_02`, BOTH Rust & Python):** `PlaneEvidence` stores only a single `(dominant_cause, pre_dom_*)` backup slot.
     - *2-Cause Non-Dominant Move:* `Kernel` ingests `A(3.5)` then `B(3.4)` (`dom=A, pre_dom=3.4`). When non-dominant `B` upgrades to `Immune(3.6)`, `old_pe.dominant_cause != B` and `event_count == 2`, so `Kernel.pre_dom` is **not cleared**. When `A` then upgrades to `Deception(3.7)`, `Kernel` rolls back to `pre_dom = 3.4` (the **ghost of `B`, which already moved to `Immune`!**), fabricating a 3rd active plane `Kernel(3.4)` backed by **zero** remaining causes and escalating an `R2` pair (`3.11`) to **`R3` (`log_e = 4.6330`, `planes=['deception','immune','kernel']`)**!
     - *3-Cause Sequential Move:* `Kernel` ingests `[C(1.3), B(3.8), A(3.9)]`. Moving `A -> Immune(4.0)` rolls `Kernel` back to `3.8` and clears `dominant_cause = 0`. Moving `B -> Deception(3.9)` then sees `dominant_cause == 0 != B` and `event_count == 2`, leaving `B(3.8)` permanently double-counted on `Kernel` (`log_e = 4.9023`, **`R3`**)!
  2. **Rust `f32` vs Python `f64` Parity Splits (`L5_03`):** `H9` upgraded `CauseSlot::peak_e` to `f64`, but left `PlaneEvidence::{fast_e, slow_e, pre_dom_fast_e, pre_dom_slow_e}` as **`f32`** in Rust (`f64` in Python):
     - *Equal-`e` `cur_max` Tie Flip:* `5.2_f64 as f32 = 5.199999809... < 5.2`. Ingesting `A(5.2, recon)` then `B(5.2, execution)` at identical `ts_ns = t0` on `Kernel` evaluates `e_clamped > cur_max` as **`true` in Rust** (flipping `dominant_cause` to `B`) vs **`false` in Python** (keeping `dominant_cause = A`). When `A` upgrades to `Immune(5.3, execution)`: **Rust keeps stale `Recon` on `Kernel` -> `R3` (`mesh.r3_corroborated_stasis`, `log_e = 3.8364`, `tactics = 2`)**, while **Python rolls back `Recon` -> `R2` (`mesh.r2_defensive_prep`, `log_e = 3.3164`, `tactics = 1`)**!
     - *`1.05` Decay Reset Boundary:* At `dt` where analytic `slow_e = 1.050000005`, Rust's `f32` cast rounds down to `1.04999995 <= 1.05` and calls `self.reset()` (wiping `credential` tactic -> **`R1`, `log_e = 2.4423`**), while Python `f64` stays `> 1.05` (**`R2`, `log_e = 2.9623`**)!
- **Root-Cause Fix:** Recompute a plane's post-removal `(fast_e, slow_e, dominant_cause, tactics_mask)` cleanly from the entity's remaining `cause_ring` slots belonging to that plane (which already holds exact `f64` `peak_e`, `plane`, `tactic`, `last_ts_secs` for every active cause!), and eliminate `f32`/`f64` divergence by matching precision across Rust and Python (or upgrading `PlaneEvidence` accumulators to `f64` / quantizing identically).
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5_harness.py` (`L5_02`, `L5_03`).

---

### RC-17 — Live Production `obs_has_role == true` Preserves Benign Discounting Across All 3 Orthogonal Planes, Allowing Compromised `dpkg` & JIT `Firefox` to Evade `R3`
- **Severity:** `HIGH`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:1117-1138`
  - `HearthAV/src/monitoring/hearth_mesh.py:1066-1078`
- **Mathematical / Code Defect:**
  `H9` wrote `allow_role_discount = !exempt_from_discount && (obs_has_role || pre_planes < 2)`. This only disables discounting on the 3rd plane when `obs_has_role == false` (covering `RT15`'s unlabeled follow-ups). In live production, `service.rs` and `observation_from_alert` attach the process's verified `benign_role` to **every** observation (`obs_has_role == true`), so the `0.35`–`0.42` benign discount stays permanently active even during a corroborated 3-plane compromise:
  - **Compromised `/usr/bin/dpkg` (`Pkg`, `discount = 0.35`):** Real `hearthd` card values across 3 orthogonal planes — `protect.denied` (`Static 4.6`) + `sensor.persistence_write` (`Kernel 4.8`) + `fw.feed` C2 (`Network 5.4`) — are discounted to `(2.26, 2.33, 2.54)` -> **`log_e = 3.6334 < 3.65` (`R2`, evades `R3`!)** (`L5_10`).
  - **Compromised `/usr/bin/firefox` (`Browser`, `is_jit_role() == true`, `discount = 0.42`):** Because `is_jit_role()` disables `non_jit_mem_bypass` at *all* `e_raw` values (even `e_raw = 8.0`!), in-process shellcode + C2 (`Memory(8.0) + Network(6.0)`) is discounted to **`R2` (`log_e = 3.0226`)**, and 3-plane `Static(3.8) + Memory(4.2) + Network(3.9)` is discounted to **`R2` (`log_e = 3.2459 < 3.65`)** (`L5_10`)! (Note: adding a verified `Deception` trap does hit `R4`.)
- **Root-Cause Fix:** Disable benign-role discounting whenever `pre_planes >= 2` (3rd orthogonal plane arriving on an already 2-plane active entity) AND `e_raw >= 3.5` regardless of `obs_has_role`, and exempt extreme high-confidence non-JIT-characteristic memory findings (`e_raw >= 7.0`, e.g., unbacked ELF/shellcode hollowing) even on `is_jit_role()` processes (normal benign browser/IDE/gaming JIT memory observations stay `<= 3.0`, as verified in `B02`, `B05`, `RT25`, `RT27`, `L5_16`–`L5_18`).
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5_harness.py` (`L5_10`).

---

### RC-18 — Post-`H9` Non-Mutating Decay Regression: Stale `PlaneEvidence::is_active()` Permanently Blinds `CueKind::MemInspect` & Spuriously Fires `ImmunePreShadow`
- **Severity:** `HIGH`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs:392-394`
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:842-847, 919-927`
  - `HearthAV/src/monitoring/hearth_mesh.py:935-937, 958, 972`
- **Code Defect:**
  `H9` fixed `RC-01` by making `PlaneEvidence::effective_e(now_ns)` non-mutating (`&self`), meaning `decay_to()` only resets a plane when a *new* observation hits that same plane. However, `emit_surgical_cues` (`mod.rs:845, 922, 926`, `hearth_mesh.py:935-937`) still tests `PlaneEvidence::is_active()` (`event_count > 0`) instead of `pe.effective_e(mono_ts) > 1.15`!
  - In `L5_11`:
    1. A long-running process with ONE mild `Memory(1.3)` observation at `t0` decays to `effective_e = 1.000000` over 30 days, yet `event_count` remains `1` — **permanently blinding `cue.mem_inspect`** (`cues = []`) when `Static(4.5)` fires at `t0 + 30d` in both Rust and Python!
    2. A process with mild `Static(1.3) + Deception(1.3)` at `t0` (decayed to `1.000000` after 30 days) retains `event_count == 1` on both planes and **spuriously fires `cue.immune_pre_shadow`** when an unrelated `Network(8.0)` fires at `t0 + 30d`!
- **Root-Cause Fix:** Replace `PlaneEvidence::is_active()` in `emit_surgical_cues` / `_emit_cues` with `pe.effective_e(mono_ts) > 1.15` (consistent with `compute_fusion`).
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5_harness.py` (`L5_11`).

---

### RC-19 — `sync_learning_state` / `maybe_recover_degraded` Wipe `hard_integrity_frozen` After `R5` Compromise + `u64::MAX` Freeze Saturation Parity Split
- **Severity:** `MEDIUM`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:489-494, 1008-1016, 1032-1040`
  - `HearthAV/core/bins/hearthd/src/service.rs:519`
  - `HearthAV/src/monitoring/hearth_mesh.py:419-423, 1019, 1226-1229`
  - `HearthAV/src/monitoring/monitor.py:1167`
- **Code Defects:**
  1. **Automatic Unfreeze After `R5` Kernel Compromise (`L5_12`):** Inside `ingest()`, `hard_integrity_frozen` properly survives `telemetry_loss + 120s`. However, `monitor.py:1167` (`sync_learning_state(self.mesh, paused=False)`) and `service.rs:519` (`Host::maybe_recover_degraded`) both invoke `mesh.resume_learning()`, which **unconditionally sets `hard_integrity_frozen = false`**. Sixty seconds after an `R5` `protect.rogue_bpf` or `coverage.cross_view` compromise, automated recovery silently unfreezes online baseline learners!
  2. **`u64::MAX - 1000` Saturation Parity Split & 1 µs Unfreeze (`L5_13`):** On `telemetry_loss` at `ts_ns = u64::MAX - 1000`, Rust computes `loss_frozen_until_ns = mono_ts.saturating_add(60s) = u64::MAX`, so the very next event at `u64::MAX` (`+1 µs` later) satisfies `mono_ts >= loss_frozen_until_ns` (`u64::MAX >= u64::MAX` -> **`true`**) and **unfreezes after 1 µs** (`rs: learning_frozen=False`)! Meanwhile Python computes arbitrary-precision `mono_ts + 60s = u64::MAX + 59.999999s`, staying **permanently frozen** (`py: learning_frozen=True`)!
- **Root-Cause Fix:** Split `resume_learning()` into `resume_transient_loss()` (called by `sync_learning_state` and `maybe_recover_degraded`; clears `learning_frozen` ONLY when `!hard_integrity_frozen`) vs explicit operator-invoked `force_resume_after_integrity_reset()`; for `u64::MAX`, check `mono_ts.saturating_sub(loss_started_ns) >= TELEMETRY_LOSS_RECOVERY_NS` (recording `loss_started_ns` instead of adding `+60s` into an overflowing deadline) in both Rust and Python.
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5_harness.py` (`L5_12`, `L5_13`).

---

### RC-20 — `merge_entity_into` Phantom `Tactic::Execution` & Dropped `cause_slots`, `Spawn` Fake Tactic Injection, `PriorityBridgeTable` Tie-Break Parity Split, & `behavior.py` Cued-PID Truncation Loss
- **Severity:** `MEDIUM`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:373-389, 516-535, 635-641, 784-790`
  - `HearthAV/src/monitoring/hearth_mesh.py:315-331, 510-523, 594-598, 771`
  - `HearthAV/src/monitoring/behavior.py:1166-1171`
- **Code Defects:**
  1. **`merge_entity_into` Phantom Tactic & Dropped `cause_slots` (`L5_08`):** `merge_entity_into` hardcodes `Tactic::Execution` when transferring every active plane from a synthetic entity (`mod.rs:527`, `hearth_mesh.py:519`). Merging an unattributed `Memory(4.8, defense_evasion)` entity into a lineage receiving `Kernel(4.8, defense_evasion)` injects a phantom `Execution` tactic (`tactic_count = 2` despite only 1 tactic occurring!), inflating `R2` (`3.1372`) to **`R3` (`3.6572`)**. It also drops all non-dominant `src.cause_ring` slots (causing cause `580102` to double-count across `Memory + Kernel + Static` -> **`R4`, `5.5957`**) and discards `src.last_cue_ts`.
  2. **Benign `e=0.1` `EdgeKind::Spawn` Fake Tactic Amplification (`L5_04`):** `EdgeKind::Spawn` transfers parent planes using **`obs.tactic`** (`mod.rs:789`, `hearth_mesh.py:771`) instead of preserving the parent plane's own `tactics_mask`! On an unkeyed `R2` parent (`Static(4.8) + Memory(4.8)`, `tactics = 1`, `log_e = 3.1372`), sending 4 purely benign `e = 0.1` `Spawn` events carrying distinct tactics (`recon`, `credential`, `impact`, `lateral`) stamps all 4 fake tactics onto the child's inherited `Static`/`Memory` planes, escalating the child to **`R3` (`log_e = 3.7145`, `tactics = 4`)** — higher than its own parent! (Note: the `A FileWrite -> B FileRead+FileWrite -> A FileRead` cycle check in Part A of `L5_04` remained safely bounded!)
  3. **`PriorityBridgeTable` (& `latch`) Equal-Priority Tie-Break Parity Split (`L5_07`):** When `clipboard_bridge.hot` (`cap = 16`) is full with identical `(e_val = 5.5, ts_ns = t0)` entries inserted in descending key order (`570016..570001`), Rust's `BTreeMap` iterates keys ascending (evicting smallest key `570001`) while Python's `dict` iterates by insertion order (evicting oldest key `570016`). Subsequent `ClipboardExec(570001)` hits **`R3` (`log_e = 3.6750`, `planes=['intent','kernel']`) in Python** vs **`R1` (`log_e = 1.6487`, `planes=['kernel']`) in Rust**! The identical tie-break drift exists in `self.latch` eviction (`mod.rs:635`, `hearth_mesh.py:594`).
  4. **`behavior.Processes.inspect_mappings` Truncation Drops Cued PIDs (`L5_14`):** `behavior.py:1167-1168` pops **every** matched PID from `self.cued_pids` *before* line 1171 truncates `urgent = urgent[:self.batch // 2]`. With `batch = 4` (`batch // 2 = 2`) and 5 cued PIDs (`90101..90105`), `inspect_mappings` inspected `90101, 90102`, popped all 5 from `cued_pids` (`len == 0`), and **silently dropped 3 cued PIDs (`90103, 90104, 90105`)** without ever inspecting them! (Note: invalid inputs `True/0/1/-5/"4567"` and expired entries were handled cleanly, and 64-slot `issued_nonces` wraparound matched 100% in Rust & Python.)
- **Root-Cause Fix:** Transfer `pe.tactics_mask` directly (never synthetic `Tactic::Execution` or child `obs.tactic`) in `merge_entity_into` and `EdgeKind::Spawn`, replay/merge `src.cause_ring` and `max(last_cue_ts)` in `merge_entity_into`, add explicit key tie-breaking (`k < victim_k` when `expired == victim_expired && e == victim_e && ts == victim_ts`, and `k < victim_k` in `latch` eviction) in Python to match Rust `BTreeMap`, and in `behavior.py:1167-1171` pop only `p` that actually survive `urgent[:self.batch // 2]`.
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5_harness.py` (`L5_04`, `L5_07`, `L5_08`, `L5_14`).

---

### RC-21 — Independent Normal + Emergency Battery Buckets Exceed Documented `21 / min` Wakeup Ceiling by +49% (`31.3 / min`) Under Mixed `Strict` Storm
- **Severity:** `MEDIUM`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/voi.rs:21-31, 249-279, 337-368`
  - `HearthAV/src/monitoring/hearth_mesh.py:837-917`
- **Mathematical / Code Defect:**
  `voi.rs:22` specifies Battery refill `0.35 / s = 21 / min sustained wakeup ceiling`. However, `self.emergency_tokens` (`0.15 / s = 9 / min`, burst `6.0`) refills and debits **independently** of `self.tokens` (`0.35 / s = 21 / min`, burst `12.0`). Under an interleaved 10-minute mixed `Strict`-mode Battery storm (`Kernel(4.2)` + `Immune(5.2)` `WallEgressHold` + `telemetry_loss` `FreezeLearners` + benign noise in `L5_15`), both buckets fire alternating uncoalesced wake bursts, producing **`313` wake bursts (`323` cues) in 10 minutes = `31.3 wakes/min` (`1,878 wakes/hr`)** — **+49% above the documented `21 / min` Battery wakeup ceiling** (exact `EQ` parity between Rust and Python).
- **Root-Cause Fix:** Charge a shared global Battery wakeup rate limiter (or debit `0.35` combined wake rate across normal + emergency buckets while reserving `0.15 / s` of that `0.35 / s` budget for emergency cues) so combined sustained Battery wake bursts never exceed `21 / min`.
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5_harness.py` (`L5_15`).

---

## 5. What Held Up (Passing Controls & Positive Verification)

1. **All 28 Round 1 Law 4 Probes (`RT01`–`RT28`) — `28 / 28 PASS`, `28 / 28 EQ`:** All 12 Round 1 root causes (`RC-01`–`RC-12`) remained completely closed on independent re-execution.
2. **Strict-Mode Unseen Benign Twins (`L5_16`, `L5_17`, `L5_18`) — `3 / 3 PASS`, `3 / 3 EQ`:** Zero `R3+` false-positive containment lockouts across 5 unseen realistic workflows in **`Strict` mode** (`R3 = 3.15`):
   - `L5_16` LLVM LTO build + Flatpak upgrade: `max = R1` (`1.6853`), `EQ`
   - `L5_17` VSCode IDE (4 mild planes `<= 2.6`) + Docker Compose: `max = R1` (`1.4588`), `EQ`
   - `L5_18` Steam/Proton DXVK shader compile + KeePassXC + Firefox: `max = R1` (`1.2083`), `EQ`
3. **`from_verified_path` / `classify_verified_benign_role` Surface Parity (`L5_09` Part A):** `16 / 16` exact Rust `<->` Python parity on tricky paths (`/usr/bin/env -> ""`, `/usr/bin/dpkg/ -> ""`, `/usr/bin/dpkg (deleted) -> ""`, `/usr/bin/../tmp/dpkg -> ""`, `/tmp/hearthd -> ""`, NUL bytes `-> ""`). *(Minor hygiene note: non-canonical `/usr/bin//dpkg` and `/usr/bin/./dpkg` return `"pkg"` in both; rejecting `//` and `/./` would tighten canonical-path discipline.)*
4. **Causal FileWrite/FileRead Ping-Pong Cycle (`L5_04` Part A):** `A FileWrite -> B FileRead+FileWrite -> A FileRead` stayed safely bounded (`<= R2`) via `HOP_ATTENUATION = 0.78`.
5. **64-Slot `issued_nonces` Wraparound & `behavior.cue_pid` Input Validation (`L5_14`):** Exact Rust `<->` Python parity on nonce wraparound (`70 / 70` cues, `68 / 68` wakes), and `behavior.cue_pid` cleanly rejected `True`, `0`, `1`, `-5`, `"4567"` and pruned expired timestamps.

---

## 6. Read-Only Authority Verification

Verified zero modifications to `HearthAV/` and all non-`redteam/` paths (`git status --short HearthAV/` is completely empty). All audit deliverables reside strictly inside `research/hearthmesh_v1/redteam/`:
- `research/hearthmesh_v1/redteam/rt_law5_harness.py`
- `research/hearthmesh_v1/redteam/rt_law5_results.json`
- `research/hearthmesh_v1/redteam/H9_LAW5_AUDIT.md`
