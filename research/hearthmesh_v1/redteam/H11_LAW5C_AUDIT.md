# HearthMesh v1 (`H11` / `ce32210`) — Law 5c Independent Read-Only Red-Team Unseen Generalization Audit (Round 4)

## 1. Executive Verdict

**VERDICT: `REJECT`**

The Blue Team's `H11` remediation (`ce32210`) closed all 6 Round 3 root causes (`RC-22`–`RC-27`) on their targeted paths and maintained **100% Rust `<->` Python engine parity across all 78 probes** (`28/28` Law 4 + `18/18` Law 5 + `16/16` Law 5b + `16/16` Law 5c = **`78 / 78 EQ`**), while holding `MeshEngine::fixed_memory_bytes()` at **`514,560 B` (`502.50 KiB <= 512 KiB`)**.

However, deep adversarial audit of all newly introduced `H11` mechanisms and **16 brand-new, 100% synthetic Law 5c unseen generalization probes (`L5C_01`–`L5C_16`)** executed live against production Python (`hearth_mesh.py`, `hearth_mesh_rules.py`, `monitor.py`, `adaptive.py`) AND compiled Rust (`hearth-fusion` + `hearth-abi` inside `hearthav-lab:phase3` `/repo:ro` `--network none`) + live `service.rs` inspection uncovered **6 brand-new fourth-order root causes (`RC-28`–`RC-33`)** — breaking **`6 / 16`** unseen probes:

| Severity | Count | Root Causes |
|---|---:|---|
| **CRITICAL** | **1** | `RC-28` |
| **HIGH** | **3** | `RC-29`, `RC-30`, `RC-31` |
| **MEDIUM** | **2** | `RC-32`, `RC-33` |
| **Total** | **6** | **6 / 16 Law 5c probes broke defense/safety invariants; 10 / 16 held; 16 / 16 `EQ` engine parity** |

### Prior Rounds (`RC-01`–`RC-27`) Live Regression & Closure Verification on `ce32210`
Executed independently against committed `ce32210` (zero stale `H10` simulators):
```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law4_harness.py
PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5_harness.py
PYTHONDONTWRITEBYTECODE=1 python3 HearthAV/tests/monitoring/test_hearth_mesh.py
docker run --rm --network none -v "$PWD:/repo:ro" -v "$HOME/.cargo:/opt/cargo_cache:ro" \
  -e CARGO_HOME=/opt/cargo_cache -e CARGO_TARGET_DIR=/tmp/target hearthav-lab:phase3 \
  bash -lc 'cargo test --manifest-path /repo/HearthAV/core/Cargo.toml --offline -p hearth-fusion --lib && cargo test --manifest-path /repo/HearthAV/core/Cargo.toml --offline -p hearthd'
```
- **Round 1 (Law 4, `RC-01`–`RC-12`):** **`28 / 28 PASS`**, `0` broken, **`28 / 28 EQ`**, `SHA-256 overlap = 0`.
- **Round 2 (Law 5, `RC-13`–`RC-21`):** **`18 / 18 PASS`**, `0` broken, **`18 / 18 EQ`**, `SHA-256 overlap = 0`.
- **Round 3 (`RC-22`–`RC-27`) Live `H11` Verification (inside `rt_law5c_harness.py`):**
  - `RC-22` (`L5C_04`): **CLOSED** on expired-slot revival (`MAX_SLOTS_PER_PLANE <= 6`) and weak/strong cross-plane move parity (exposed fourth-order `RC-30` on rejected cross-plane moves).
  - `RC-23` (`L5C_01`): **CLOSED** on clean 0-card `gnome-shell` `Kind::Exec` -> non-`Exec` `Rwx`+`Connect(Feed)` (`R2`, `mesh.esys_advisory_only`), 0-card unverified `execve` clear (`R3`), and PID reuse (`T1 -> T2`, `R3`) — exposed fourth-order `RC-28` and `RC-29`.
  - `RC-24` (`L5C_07`): **CLOSED** on 64-bit SplitMix64 upper-32 `start_ns` isolation (`2^32`, `7*2^32`), `220` cold evictions preserving `is_synthetic=true` in `pid_index_cold`, and bare-PID TTL reset pruning `pid_index_latch` — exposed fourth-order `RC-32` on `lineage_id > 0` merge.
  - `RC-25` (`L5C_09`, `L5C_10`): **CLOSED** (`is_new_plane` preserves 5-round `Strict` 2-plane benign `flatpak`/`podman`/`cargo`/`blender` at `<= R2` while hijacked 3rd-plane `cargo` Deception & `podman` C2 escalate to `R3`).
  - `RC-26` (`L5C_11` Part A): **CLOSED** against **REAL** `monitor.Monitor.refresh_learning`, **REAL** `monitor.Monitor._observe_immune_telemetry` (`profile.paused=True`, `allow_adapt=False` across healthy post-`R5` ticks; resumes cleanly after `force_resume_after_integrity_reset()`), and **REAL** `service.rs:518-521` (`mesh.resume_learning()` before `if !mesh.learning_frozen() { pipeline.resume_learning(); }`) — exposed fourth-order `RC-33` on root-UID `protect.rogue_bpf`.
  - `RC-27` (`L5C_12`): **CLOSED** (monotonic `merge_ts` prevents 14-day-old dead synthetic `Memory(5.5)` resurrection whether `src` or `dst` advanced `+14 d`).
- **Unit tests:** `hearth-fusion --lib` **`54 / 54 PASS`**, `hearthd` (default) **`5 / 5 PASS`**, `test_hearth_mesh.py` **`8 / 8 PASS`**. *(Note: `hearthd --features live` has a pre-existing unrelated borrow-checker error in `wall.rs:1124` from `origin/main` `0dae494`, untouched by HearthMesh v1; `service.rs` itself compiles cleanly.)*

---

## 2. Programmatic SHA-256 Disjointness Proof (`overlap == 0`)

Every Law 5c probe (`L5C_01`–`L5C_16`) was programmatically checked inside `research/hearthmesh_v1/redteam/rt_law5c_harness.py` against **all 88 prior digests** under both canonical JSON and corpus-schema SHA-256 hashing:

- **Prior unique corpus digests (`s7_ablation_kvm.json`):** `26` (`T01`–`T14`, `B01`–`B12`)
- **Prior unique Law 4 digests (`rt_law4_results.json`):** `28` (`RT01`–`RT28`)
- **Prior unique Law 5 digests (`rt_law5_results.json`):** `18` (`L5_01`–`L5_18`)
- **Prior unique Law 5b digests (`rt_law5b_round3_h10_results.json`):** `16` (`L5B_01`–`L5B_16`)
- **Combined unique prior digests:** **`88`**
- **New Law 5c unseen probe digests:** **`16`** (`L5C_01`–`L5C_16`, all 16 unique)
- **SHA-256 overlaps:** **`0`** (`overlap_count == 0`, enforced by hard `assert`)
- **Synthetic safety compliance (Law 7):** 100% synthetic telemetry, RFC 5737 TEST-NET IPs (`198.51.100.{10,11,12,20,21,30}`, `203.0.113.42`), synthetic PIDs/inodes/peer tokens; zero live malware; zero network I/O (`docker run --network none`); strictly read-only against `HearthAV/`.

---

## 3. Complete Law 5c Unseen Probe Matrix (Live Python vs Live Compiled Rust)

Executed via:
```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5c_harness.py
```
Artifacts:
- Harness: `research/hearthmesh_v1/redteam/rt_law5c_harness.py`
- Machine-readable results: `research/hearthmesh_v1/redteam/rt_law5c_results.json`

| Probe ID | Category | SHA-256 (12) | Python (max / fin / logE / cues / wakes) | Rust (max / fin / logE / cues / wakes) | Parity | Status | Root Causes |
|---|---|---|---|---|---|---|---|
| `L5C_01_EXEC_ROLE_PROVENANCE_CLEAN_PATH_AND_PID_REUSE_ISOLATION` | `rc23_positive_verification` | `dcfdc2927af8` | R3 / R3 / 3.8551 / 0 / 0 | R3 / R3 / 3.8551 / 0 / 0 (`a=R2, b=R3, c=R3`) | `EQ` | **PASS** | — |
| `L5C_02_STICKY_ESYS_SURVIVES_EXECVE_AND_EXECVEAT_HIJACK_BYPASS` | `rc28_fourth_order_security_bypass` | `26a589874bde` | **R2** / **R2** / 8.1501 / 0 / 0 (`_exec_roles` reads=0) | **R2** / **R2** / 8.1501 / 0 / 0 (`vecA=R2, vecB=R2`) | `EQ` | **FAIL** | **`RC-28`** |
| `L5C_03_EXEC_ROLES_256_LRU_EVICTION_RESTORES_ESYS_LOCKOUT` | `rc29_fourth_order_esys_lockout` | `f51c968e8502` | R0 / R0 / 0.3365 / 0 / 0 | R0 / R0 / 0.3365 / 0 / 0 (`gnome=R3`!) | `EQ` | **FAIL** | **`RC-29`** |
| `L5C_04_CAUSE_SLOT_8PLANE_REVIVAL_STORM_AND_STRONG_VS_WEAK_MOVE_PARITY` | `rc22_positive_verification` | `b4bfe3095987` | R4 / R3 / 4.2858 / 6 / 4 (`max_plane=6`) | R4 / R3 / 4.2858 / 6 / 4 | `EQ` | **PASS** | — |
| `L5C_05_REJECTED_CROSS_PLANE_MOVE_ERASES_OLD_PLANE_R4_TO_R1` | `rc30_fourth_order_efuse_monotonicity` | `c270fc624495` | R3 / **R1** / 1.7918 / 0 / 0 (`Strict R4->R2`) | R3 / **R1** / 1.7918 / 0 / 0 (`Strict R4->R2`) | `EQ` | **FAIL** | **`RC-30`** |
| `L5C_06_FUSION_MAJOR_OVERWRITES_PRIMARY_PLANE_MEMFD_APT_R3_TO_R1` | `rc31_fourth_order_hearthd_evasion` | `0b5974dbc519` | **R1** / **R1** / 1.8245 / 1 / 1 | **R1** / **R1** / 1.8245 / 1 / 1 (`Pipeline=R1`) | `EQ` | **FAIL** | **`RC-31`** |
| `L5C_07_SPLITMIX64_UPPER32_START_NS_AND_COLD_EVICTION_SYNTHETIC_PRESERVATION` | `rc24_positive_verification` | `c2d71d6516a4` | R3 / R0 / 0.3365 / 1 / 1 (`pruned=True`) | R3 / R0 / 0.3365 / 1 / 1 | `EQ` | **PASS** | — |
| `L5C_08_BARE_PID_TTL_BYPASSED_ON_LINEAGE_MERGE_FALSE_R3` | `rc32_fourth_order_pid_reuse_taint` | `f20c15a830b9` | **R3** / **R3** / 3.9636 / 0 / 0 | **R3** / **R3** / 3.9636 / 0 / 0 | `EQ` | **FAIL** | **`RC-32`** |
| `L5C_09_UNSEEN_STRICT_2PLANE_BENIGN_FLATPAK_PODMAN_CARGO_NO_LOCKOUT` | `rc25_positive_benign_strict` | `833ba4d7ee27` | R2 / R1 / 1.2119 / 7 / 3 | R2 / R1 / 1.2119 / 7 / 3 | `EQ` | **PASS** | — |
| `L5C_10_UNSEEN_COMPROMISED_CARGO_3PLANE_HONEYPOT_AND_C2_ESCALATION` | `rc25_positive_compromise_3plane` | `50e4537235f0` | R3 / R3 / 4.5828 / 5 / 3 | R3 / R3 / 4.5828 / 5 / 3 | `EQ` | **PASS** | — |
| `L5C_11_LIVE_MONITOR_AND_SERVICE_R5_FREEZE_LIFECYCLE_AND_ROOT_BPF_SPLIT_BRAIN` | `rc26_live_wiring_and_rc33` | `b3fd6a57fcbd` | R5 / R0 / 1.2809 / 1 / 1 (`RC-26 OK`) | R5 / R0 / 1.2809 / 1 / 1 (`uid=0 BPF split`) | `EQ` | **FAIL** | **`RC-33`** |
| `L5C_12_MONOTONIC_MERGE_TS_14DAY_EXPIRED_SYNTHETIC_ZERO_RESURRECTION` | `rc27_positive_verification` | `18b2c7926b7b` | R1 / R1 / 1.9488 / 2 / 1 | R1 / R1 / 1.9488 / 2 / 1 | `EQ` | **PASS** | — |
| `L5C_13_UNSEEN_36H_LOTL_AI_APT_PYTHON_IDE_MEMFD_DOH_CANARY` | `unseen_apt_slow_drip` | `26375e7277c4` | R4 / R4 / 5.4896 / 3 / 1 | R4 / R4 / 5.4896 / 3 / 1 | `EQ` | **PASS** | — |
| `L5C_14_UNSEEN_BATTERY_120S_MIXED_STORM_RESERVE_FLOOR_AND_RAM_CEILING` | `unseen_voi_battery_stress` | `421bc5ccb622` | R1 / R0 / 0.4055 / 77 / 73 | R1 / R0 / 0.4055 / 77 / 73 (`514,560 B`) | `EQ` | **PASS** | — |
| `L5C_15_ADVERSARIAL_FUZZ_EXTREME_TS_NAN_U64_MAX_AND_CAUSE_SEQ_WRAP` | `unseen_fuzz_parity_stress` | `5bd56175d5dd` | R4 / R4 / 7.4900 / 23 / 3 | R4 / R4 / 7.4900 / 23 / 3 | `EQ` | **PASS** | — |
| `L5C_16_UNSEEN_CONCURRENT_MULTI_APT_PLUS_BENIGN_BACKGROUND_NO_INTERFERENCE` | `unseen_isolation_and_scale` | `beae1e068c02` | R4 / R4 / 6.4564 / 8 / 6 | R4 / R4 / 6.4564 / 8 / 6 (`514,560 B`) | `EQ` | **PASS** | — |

---

## 4. Numbered Fourth-Order Root Causes (`RC-28` – `RC-33`)

### RC-28 — Unverified `execve` / `Kind::Execveat` After Verified `E_sys` Process Grants Permanent `E_sys` Containment Immunity to Malware (`R2` Cap) + Write-Only Dead `_exec_roles` in Python
- **Severity:** `CRITICAL`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:484-494, 1260-1266, 1387-1407`
  - `HearthAV/core/bins/hearthd/src/service.rs:1557-1566`
  - `HearthAV/src/monitoring/hearth_mesh.py:412, 482-495, 1254-1258`
  - `HearthAV/core/crates/hearth-fusion/src/graph.rs:433-440`
- **Code Defects (all 3 vectors programmatically demonstrated in `L5C_02`):**
  1. **Vector A — Sticky `ent.esys_protected` / `ent.benign_role` Survives Unverified `Kind::Exec` (`/tmp/implant`):**
     Under real Linux semantics, `execve()` preserves both `pid` and `task_struct->start_boottime` (`start_ns`), and `hearth-fusion/src/graph.rs:433-440` preserves the exact same `Process` & `lineage_id`. If `/usr/bin/gnome-shell` emitted even **1** prior card (e.g., GJS JIT `Kind::Rwx` or `fw.uncategorized`), `mod.rs:1260-1261` (`hearth_mesh.py:1254-1255`) latches **`ent.esys_protected = true`** permanently on the entity. When the hijacked process subsequently calls `execve("/tmp/implant")`, `service.rs:1564` calls `mesh.register_exec_role(pid, start, "")`, which removes `(pid, start)` from `self.exec_roles` **but NEVER clears `ent.esys_protected` or `ent.benign_role` on the existing entity in `latch`/`cold`!**
     - **Observed Live Result:** Both live Rust (`Pipeline` + `MeshEngine`, `log_e = 5.9437`, and engine `log_e = 8.1501`) and live Python (`log_e = 8.1501`) permanently cap the unverified 4-plane `/tmp/implant` APT at **`R2` (`mesh.esys_advisory_only`)**! *(Identical defect preserves sticky `ent.benign_role` e.g. `Pkg` `0.35x` discount after unverified `execve`.)*
  2. **Vector B — `service.rs:1560` Misses `Kind::Execveat` Completely (Even With ZERO Prior Cards!):**
     `service.rs:1560` filters strictly on `ev.kind == hearth_abi::Kind::Exec && ev.reason == hearth_abi::Reason::None`, ignoring **`Kind::Execveat`** (`hearth-abi/src/lib.rs:37`, valid V2 ABI frame used for fileless `memfd` execution!). When `/usr/bin/gnome-shell` has **`0` prior cards** (`ent` does not even exist yet) and an attacker executes a fileless implant via `Kind::Execveat`, `service.rs:1560` skips `register_exec_role` completely — leaving `(pid, start) -> BenignRole::Esys` intact in `exec_roles`.
     - **Observed Live Result:** Live Rust `Pipeline` + `MeshEngine` caps the fileless `Kind::Execveat` memfd implant (`Rwx` + `Connect(Feed)`) at **`R2` (`mesh.esys_advisory_only`, `log_e = 3.8551`)**!
  3. **Vector C — Python `self._exec_roles` Is 100% Write-Only Dead Code (`hearth_mesh.py:412, 482-495`):**
     `HearthMeshEngine.register_exec_role()` writes to `self._exec_roles`, but **zero lines anywhere in `hearth_mesh.py`** ever read `self._exec_roles` (`py_exec_roles_read_references == 0`). Registering `/usr/bin/gnome-shell` via `eng.register_exec_role(4202, 42002, "/usr/bin/gnome-shell")` followed by `Memory(5.2)` + `Network(5.4)` ignores `_exec_roles` and emits **`R3` (`mesh.r3_corroborated_stasis`)**!
- **Root-Cause Fix:**
  1. In `service.rs:1560`, match `matches!(ev.kind, Kind::Exec | Kind::Execveat) && ev.reason == Reason::None` (and for `Kind::Execveat` with `ev.ino == 0` / unverified `memfd`, `package_path` returns `None`, passing `""` into `register_exec_role`).
  2. Inside `MeshEngine::register_exec_role(pid, start_ns, verified_path)` (both Rust & Python): when `role` changes to `BenignRole::None` (or changes away from `Esys` / previous role) on a `(pid, start_ns)` that maps via `pid_index_latch`/`pid_index_cold` to an existing entity, **revoke `ent.esys_protected = (pid == 1)` and reset `ent.benign_role = role`** (unless `pid == 1`)! Even cleaner: do NOT make `esys_protected` sticky across exec transitions when `exec_roles` explicitly records an exec transition; bind `Esys` / `BenignRole` provenance to the active `(pid, start_ns)` exec image!
  3. In Python `hearth_mesh.py`: consult `self._exec_roles.get((obs.pid, obs.start_ns))` inside `ingest` (when `obs.benign_role == ""` and not a target-file spoof, or expose a matching `lookup_exec_role` path used by `dispatch_monitor_signal`/`ingest`) so Rust and Python share identical exec-provenance semantics!
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5c_harness.py` (`L5C_02`).

---

### RC-29 — Flat Unprotected 256-Entry `exec_roles` LRU (No `E_sys` Priority Tier, No `Kind::Exit` Pruning, Non-Touching `.get()`) Evicts `gnome-shell` / `pipewire` / `Xorg` After Any 256 Verified Build Execs -> `R3` Desktop Lockout
- **Severity:** `HIGH`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:33, 426, 484-494, 1387-1394`
  - `HearthAV/core/bins/hearthd/src/service.rs:1557-1566`
  - `HearthAV/src/monitoring/hearth_mesh.py:113, 412, 482-495`
- **Code Defect (`L5C_03`):**
  Long-lived critical desktop processes (`/usr/bin/gnome-shell`, `/usr/bin/pipewire`, `/usr/bin/Xorg`, `/usr/bin/dbus-daemon`) execute `Kind::Exec` **once at login** (emitting `0` fusion cards, so they do not reside in `latch` or `cold` and depend 100% on `exec_roles`). Yet `exec_roles` is a flat `BoundedTable<(u32, u64), BenignRole>` of `MAX_EXEC_PROVENANCE = 256` with:
  1. Zero priority isolation for `BenignRole::Esys` entries,
  2. Zero `Kind::Exit` cleanup in `service.rs` (dead short-lived build PIDs permanently occupy `exec_roles` until evicted),
  3. Non-refreshing `.get(...)` instead of `.touch_get(...)` at `mod.rs:1389`.
  - **Observed Live Result:** In `L5C_03`, after booting 4 `E_sys` daemons and running `260` routine short-lived verified `/usr/bin/gcc` `Kind::Exec` + `Kind::Exit` pairs (a fraction of a single `cargo build` or `apt upgrade`), all 4 `E_sys` daemons are evicted from `exec_roles`. When `/usr/bin/gnome-shell` later emits `Kind::Rwx` + `Kind::Connect(Reason::Feed)` through live compiled Rust `Pipeline` + `MeshEngine`, `exec_roles` returns `None` and `MeshEngine` triggers **`R3` (`mesh.r3_corroborated_stasis`, `log_e = 3.8551`) `E_sys` desktop lockout**!
- **Root-Cause Fix:**
  - Split `exec_roles` into a dedicated pinned `esys_exec_roles` table (e.g., cap `64` reserved exclusively for `BenignRole::Esys`, immune to non-`Esys` build/exec churn) plus a `192`-slot `exec_roles` LRU for non-`Esys` benign roles (same `256` total entry budget -> `0 B` memory increase, strictly `<= 512 KiB`!).
  - Add `mesh.unregister_exec_role(ev.pid, ev.start)` called on `Kind::Exit && Reason::None` in `service.rs` so exited short-lived processes immediately release their `exec_roles` slot!
  - Use `.touch_get(...)` when reading `exec_roles` so active long-lived benign roles stay hot.
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5c_harness.py` (`L5C_03`).

---

### RC-30 — Rejected Cross-Plane Move `else` Branch Erases Live Cause From Old Plane, Violating Evidence Monotonicity and Collapsing Live `R3` (`3.9010`) -> `R1` (`1.7918`) and `Strict R4` (`4.8200`) -> `R2` (`2.1500`)
- **Severity:** `HIGH`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs:643-661`
  - `HearthAV/src/monitoring/hearth_mesh.py:837-848`
- **Mathematical / Code Defect (`L5C_05`):**
  When an existing live cause `C_mem` on `old_plane` (`Memory`, `e = 4.9`) receives a strictly stronger observation (`e = 5.0 > 4.9`) on a different `plane` (`Network`) that already holds `MAX_SLOTS_PER_PLANE = 6` stronger distinct causes `N1..N6` (`e = 6.0`, `N_i != C_mem`), `efuse.rs:657-661` (`hearth_mesh.py:846-847`) executes:
  ```rust
  } else if let Some(slot) = self.cause_ring.get_mut(idx) {
      *slot = CauseSlot::default();
  }
  ```
  This **deletes `C_mem` from `Memory` completely** instead of leaving `C_mem` intact on `Memory`!
  - **Observed Live Result (BOTH live Python and live compiled Rust):**
    - **Adaptive Mode:** Entity holding `Network[N1..N6 = 6.0]` + `Memory[C_mem = 4.9]` is at live **`R3` (`log_e = 3.9010`, `planes = ['memory', 'network']`)**. Receiving strictly stronger `Network(5.0, cause_key=C_mem)` erases `C_mem` from `Memory` and collapses the verdict to **`R1` (`log_e = 1.7918`, `planes = ['network']`)**!
    - **Strict Mode:** Entity holding `Network[N1..N6 = 50.0]` + `Memory[C_mem = 49.0]` is at live **`R4` (`log_e = 4.8200`, `planes = ['memory', 'network']`)**. Receiving strictly stronger `Network(49.5, cause_key=C_mem)` erases `C_mem` from `Memory` and collapses the verdict to **`R2` (`log_e = 2.1500`, `planes = ['network']`)**!
  - **Why Deleting Is Mathematically Unnecessary (Vovk-Wang Soundness):** Because `Network` rejected admitting `C_mem`, `C_mem` is **not** counted on `Network` (all 6 slots on `Network` belong to orthogonal distinct causes `N1..N6 != C_mem`). Keeping `C_mem` intact on `Memory` counts `C_mem` at most once, preserves `C_mem` in the dedup ring, preserves `L5B_02` (`Kernel(1.3)` staying on `Kernel` is `< 0.45` and never disturbs `Network` or `Static+Network R3`), and guarantees evidence monotonicity!
- **Root-Cause Fix:** Remove the destructive `else` branch (`*slot = CauseSlot::default()` / `ent.cause_slots[found_idx] = _CauseSlot(...)`) in `efuse.rs:657-661` and `hearth_mesh.py:846-847` so a rejected cross-plane move cleanly fails closed as a no-op (preserving the existing slot on `old_plane` untouched).
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5c_harness.py` (`L5C_05`).

---

### RC-31 — Derived `fusion.major` Summary Card Shares Identical `cause_key` With Primary `Memory`/`Static`/`Network` Card on Same Frame, Overwriting Primary Plane Into `Plane::Kernel` (`MemfdExec` + `SensitivePersistence` APT Downgraded `R3 -> R1`)
- **Severity:** `HIGH`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:1344-1378, 1408-1422`
  - `HearthAV/core/crates/hearth-fusion/src/lib.rs:428-508`
  - `HearthAV/core/bins/hearthd/src/service.rs:1567-1575`
- **Code Defect (`L5C_06`):**
  When a single kernel frame triggers both a primary non-`Kernel` rule and `fusion.major` in `hearth_fusion::Pipeline::feed_with_context` (e.g., `Kind::Exec(Class::MemfdExec)` emitting `[sensor.memory_execution, fusion.major]`, or `fw.feed`/`protect.denied`/`fusion.yara` + `fusion.major`), both `Card`s share identical `(card.ts, card.lineage, card.pid)` and therefore receive the **exact same `cause_key`** at `mod.rs:1416`:
  ```rust
  cause_key: card.ts ^ (card.lineage.rotate_left(7)) ^ u64::from(card.pid),
  ```
  Because `fusion.major` is a **derived composite summary card** mapped to `Plane::Kernel` with `e = card.score.clamp(2.5, 12.0)` (higher than `sensor.memory_execution = 5.2`, `protect.denied = 4.6`, `fw.feed = 5.4`, `fusion.yara = 5.4`), `merge_plane_with_tmask` **moves the primary cause OUT of `Plane::Memory` (or `Static`/`Network`) and INTO `Plane::Kernel`!**
  - **Observed Live Result (`L5C_06` via real `hearth_fusion::Pipeline` + `MeshEngine`):**
    1. Frame 1 (`Kind::Exec(Class::MemfdExec)`, `MEMFD`, `ephemeral_exec=true`) emits:
       - `sensor.memory_execution` -> `R1`, `log_e = 1.6487`, `planes = ['memory']`
       - `fusion.major` (`score = 6.2`) -> **overwrites `planes` to `['kernel']`**, `log_e = 1.8245`!
    2. Frame 2 (`Kind::Write(Class::SensitivePersistence)`) emits `sensor.persistence_write` (`score = 10.52`, `Plane::Kernel`):
       - Because Frame 1's `Memory` evidence was erased into `Kernel`, BOTH frames collapse onto a single plane **`['kernel']` -> `R1` (`log_e = 1.8245`, `mesh.r1_silent_cue`)** instead of corroborating `Memory + Kernel` (`1.6487 + 1.5686 + 0.30 + 0.22 = 3.7373 >= 3.65` -> **`R3`**)!
- **Root-Cause Fix:**
  - `fusion.major` is a **derived summary card** computed from the underlying rule cards already emitted by `Pipeline` (violating anti-echo physical independence when ingested on top of a primary card from the same frame!). Either:
    1. Only ingest `fusion.major` inside `service.rs` when no primary rule card was emitted on that frame (or skip `fusion.major` as a derived summary when the frame already produced a primary physical card), **OR**
    2. In `ingest_fusion_card_with_path`, never allow `fusion.major` to overwrite an existing `Memory`/`Static`/`Network` `CauseSlot` onto `Plane::Kernel` (e.g., skip `fusion.major` when `cards` already contains a primary rule card, preserving exact anti-echo independence and zero plane hijacking!).
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5c_harness.py` (`L5C_06`).

---

### RC-32 — Bare-PID `UNVERIFIED_PID_TTL_NS` (`3 s`) Completely Bypassed Inside `resolve_entity_key` When Reused Bare PID Arrives With `lineage_id > 0` (`1 Hour` Later -> False `R3`)
- **Severity:** `MEDIUM`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:693-730`
  - `HearthAV/src/monitoring/hearth_mesh.py:660-681`
- **Code Defect (`L5C_08`):**
  While `ingest()` enforces `UNVERIFIED_PID_TTL_NS = 3 s` when a bare PID `(pid, start_ns=0)` arrives with `lineage_id == 0` (`mod.rs:1242-1253`, `hearth_mesh.py:1238-1248`), `resolve_entity_key` runs **earlier** (`mod.rs:693-730`, `hearth_mesh.py:660-681`) when `obs.lineage_id > 0 && obs.pid > 0` and unconditionally merges any `synth_ent` found at `(obs.pid, obs.start_ns)` into `obs.lineage_id` **without checking `UNVERIFIED_PID_TTL_NS` when `obs.start_ns == 0 && synth_ent.last_start_ns == 0`**!
  - **Observed Live Result (BOTH live Python and live compiled Rust):**
    - At `t0`, attacker bare PID `(70801, start_ns=0, lineage_id=0)` latches `Memory(6.0)`.
    - **1 hour (`3600 s >> 3 s`) later**, an innocent process reusing PID `70801` (`start_ns=0`, `lineage_id=708001`) emits a single `Static(5.4)` observation. `resolve_entity_key` merges the 1-hour-old attacker `Memory(6.0)` into innocent lineage `708001` -> **FALSE `R3` (`mesh.r3_corroborated_stasis`, `log_e = 3.9636`, `planes = ['memory', 'static']`)**!
- **Root-Cause Fix:** Inside `resolve_entity_key` (both `mod.rs:708` and `hearth_mesh.py:669`), before merging `synth_ent` into `obs.lineage_id`, check:
  ```rust
  let bare_expired = obs.start_ns == 0
      && synth_ent.last_start_ns == 0
      && synth_ent.last_seen_ns > 0
      && raw_ts.saturating_sub(synth_ent.last_seen_ns) > UNVERIFIED_PID_TTL_NS;
  ```
  If `bare_expired` is true, drop `synth_ent` and remove `(obs.pid, 0)` from `pid_index_latch` instead of merging it into `obs.lineage_id`!
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5c_harness.py` (`L5C_08`).

---

### RC-33 — Host-Level Root-UID (`uid = 0`) `protect.rogue_bpf` Split-Brain in `hearthd` `service.rs:1494-1512` Freezes Desktop `monitor.py` at `R5` While Leaving `hearthd` `MeshEngine` & `Pipeline` Unfrozen
- **Severity:** `MEDIUM`
- **Citations:**
  - `HearthAV/core/bins/hearthd/src/service.rs:1494-1512` (contrast with `coverage.cross_view` at `service.rs:1415-1427`)
  - `HearthAV/src/monitoring/hearth_mesh.py:1369-1374`
- **Code Defect (`L5C_11` Part B):**
  When a root / non-enrolled process (`uid = 0`, the real UID holding `CAP_BPF` on Linux) triggers `Kind::Module, Reason::RogueBpf` (`hearth_abi::Event::program_load(&frame)` decodes `Some(Event { uid: 0, .. })`, verified live in Rust!), `service.rs:1495-1511` logs `"protect.rogue_bpf"` to the ledger, broadcasts `client.push("protect.rogue_bpf", 0)` to every desktop client — and then executes **`continue;` BEFORE calling `mesh.ingest(...)` and BEFORE calling `pipeline.suspend_learning()`!**
  - **Observed Split-Brain:**
    - Desktop `monitor.py` receives `"protect.rogue_bpf"` -> `observation_from_alert` creates `Plane::Integrity, hard_invariant=True` -> **`monitor.py` enters `R5` (`hard_integrity_frozen = True`, `profile.paused = True`)**!
    - Meanwhile **`hearthd`'s own `MeshEngine` remains unfrozen (`learning_frozen == false`) and `hearthd`'s `Pipeline` continues online baseline adaptation** despite a confirmed kernel-level rogue BPF load!
- **Root-Cause Fix:** Inside `service.rs:1495-1511` (mirroring `coverage.cross_view` at `service.rs:1416-1426`), ingest a host-level `Plane::Integrity, Tactic::PrivEsc, e_value: 15.0, hard_invariant: true, telemetry_loss: true` observation into `mesh` and invoke `pipeline.suspend_learning()` (and `host.mark_degraded()`) before `continue;`.
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5c_harness.py` (`L5C_11`).

---

## 5. What Held Up Strongly in `H11` (Verified Passing Controls)

1. **100% Rust `<->` Python Engine Parity (`78 / 78 EQ` across Rounds 1–4, `16 / 16 EQ` in Law 5c):** Zero precision, tie-break, cue, wake, or entity-tier divergences across all 16 Law 5c probes — including the 280-event `NaN`/`+-Inf`/`1e308`/`u64::MAX`/`ts=0`/backward-jump/forged-nonce adversarial fuzz probe (`L5C_15`).
2. **All 6 Round 3 Fixes (`RC-22`–`RC-27`) Verified Closed on Live `H11` Code:**
   - `RC-22` (`L5C_04` — PASS, `EQ`): 8-plane revival storm respected `MAX_SLOTS_PER_PLANE <= 6` (`{'deception': 1, 'kernel': 1, 'memory': 1, 'network': 6, 'static': 1}`), 4-plane APT reached `R4`, weak move kept `R3`, strong move upgraded cleanly.
   - `RC-23` (`L5C_01` — PASS, `EQ`): 0-card `gnome-shell` `Kind::Exec` -> `Rwx`+`Feed` stayed `R2` (`mesh.esys_advisory_only`), 0-card unverified `execve` cleared `exec_roles` (`R3`), PID reuse `T1 -> T2` stayed isolated (`R3`).
   - `RC-24` (`L5C_07` — PASS, `EQ`): 64-bit SplitMix64 zero collision across `2^32` and `7*2^32` `start_ns` offsets; `220` cold evictions preserved `is_synthetic=true` so real lineage merge reached `R3`; bare-PID TTL reset pruned `pid_index_latch` cleanly.
   - `RC-25` (`L5C_09`, `L5C_10` — `2 / 2 PASS`, `2 / 2 EQ`): 5-round `Strict` 2-plane `flatpak`, `podman`, `cargo`, and mild `blender` all stayed `<= R2`; real 3rd-plane hijacks (`cargo` Deception, `podman` C2) escalated to `R3`.
   - `RC-26` (`L5C_11` Part A — live `monitor.py` + `service.rs:518-521` verified): **REAL** `Monitor.refresh_learning` and **REAL** `Monitor._observe_immune_telemetry` kept `profile.paused=True` and `allow_adapt=False` across healthy post-`R5` ticks until `force_resume_after_integrity_reset()`, after which `profile.paused=False` and `allow_adapt=True` resumed cleanly.
   - `RC-27` (`L5C_12` — PASS, `EQ`): Out-of-order backward `raw_ts = t0` `merge_entity_into` kept 14-day-old dead synthetic `Memory(5.5)` decayed (`R1`, zero `Memory` resurrection) in both `src`-advanced and `dst`-advanced cases.
3. **Unseen 36-Hour Slow-Drip LOTL AI-APT (`L5C_13` — PASS, `EQ`):** Compromised `/usr/bin/code` -> 10h `python3` memfd -> 22h RFC 5737 DoH exfil (`R3`) -> 36h Deception canary (`R4`, `log_e = 5.4896`).
4. **Unseen 120s Mixed Battery Storm, Reserve Floor & Memory Ceiling (`L5C_14` — PASS, `EQ`):** Post-drain `WallEgressHold` admitted via `2.0` emergency floor; `73` wakes across `40 s + 120 s` (`<= 80` theoretical ceiling, `<= 21/min` steady-state SLA); `fixed_memory_bytes() = 514,560 B` (`502.50 KiB <= 512 KiB`).
5. **High-Density Concurrent Isolation (`L5C_16` — PASS, `EQ`):** `2` stealth APTs reached `R3`/`R4`, `3` repeating benign roles (`firefox`, `flatpak`, `borg`) and `pipewire` (`E_sys`) stayed `<= R2` amidst `300` noisy cold entities (`cold <= 176`, `latch <= 256`).

---

## 6. Read-Only Authority Verification

Verified zero modifications to `HearthAV/` and all non-`redteam/` paths (`git status --short HearthAV/` is completely empty). All Law 5c audit deliverables reside strictly inside `research/hearthmesh_v1/redteam/`:
- `research/hearthmesh_v1/redteam/rt_law5c_harness.py`
- `research/hearthmesh_v1/redteam/rt_law5c_results.json`
- `research/hearthmesh_v1/redteam/H11_LAW5C_AUDIT.md`
