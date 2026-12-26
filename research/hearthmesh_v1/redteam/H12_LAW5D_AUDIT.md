# HearthMesh v1 (`H12` / `ae318fe`) — Law 5d Independent Read-Only Red-Team Final Generalization Audit (Round 5)

## 1. Executive Verdict

**VERDICT: `REJECT`**

The Blue Team's `H12` remediation (`ae318fe`) cleanly closed all 6 Round 4 root causes (`RC-28`–`RC-33`) on their targeted direct vectors, preserved **100% regression compliance across Rounds 1–4** (`28/28` Law 4 + `18/18` Law 5 + `55/55` Rust `hearth-fusion` + `5/5` Rust `hearthd` + `9/9` Python `test_hearth_mesh.py`), maintained **100% Rust `<->` Python engine parity across all 90 cumulative probes** (`28 + 18 + 16 + 16 + 12 = 90 / 90 EQ`), and held `MeshEngine::fixed_memory_bytes()` at **`514,560 B` (`502.50 KiB <= 512 KiB`)**.

However, ruthless adversarial audit of the newly introduced `H12` code paths (`efuse.rs`, `mod.rs`, `service.rs`, `hearth_mesh.py`) and **12 brand-new, 100% synthetic, SHA-256-disjoint Law 5d generalization probes (`L5D_01`–`L5D_12`)** executed live against production Python AND live compiled Rust (`hearth-fusion` + `hearth-abi` inside `hearthav-lab:phase3` `/repo:ro` `--network none`) uncovered **3 brand-new fifth-order security & correctness root causes (`RC-34`–`RC-36`)** directly introduced or left open by `H12`'s `RC-28`, `RC-31`, and `RC-32` changes — breaking **`3 / 12`** unseen probes:

| Severity | Count | Root Causes |
|---|---:|---|
| **CRITICAL** | **1** | `RC-34` (Shared-lineage child `fork()+execve("/usr/bin/dbus-daemon")` launders permanent `E_sys` `R2` containment immunity — and `/usr/bin/apt` launders `Pkg` `0.35x` discount — onto unverified parent `/tmp/implant`!) |
| **HIGH** | **2** | `RC-35` (Post-merge non-synthetic bare-PID `(pid, 0)` lookup bypasses `UNVERIFIED_PID_TTL_NS` -> 1h recycled PID hits FALSE `R4` AND recycled malware inherits `E_sys` `R2` immunity!), `RC-36` (`service.rs:1590` `has_primary_card` misclassifies zero-evidence `"fusion.suspicion"` as a primary card and silently drops live Tier-Zero Cloud IMDS `169.254.169.254` `fusion.major` from `R3` to `R0`!) |
| **Total** | **3** | **3 / 12 Law 5d probes broke security/safety invariants; 9 / 12 held; 12 / 12 `EQ` engine parity** |

---

### Prior Rounds (`RC-01`–`RC-33`) Live Regression & Verification on `ae318fe`
Executed independently against live committed `ae318fe`:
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
- **Unit Test Suites:** `hearth-fusion --lib` **`55 / 55 PASS`**, `hearthd` **`5 / 5 PASS`**, `test_hearth_mesh.py` **`9 / 9 PASS`**.
- **Round 4 (`RC-28`–`RC-33`) Live `H12` Verification (inside `rt_law5d_harness.py`):**
  - **`RC-28` (`L5D_01` Part A):** **CLOSED** on direct paths (`gnome-shell` 1-card -> unverified `Kind::Exec` revokes sticky `esys_protected` to `R3`/`R4`; fileless `Kind::Execveat` with `ev.ino == 0` & `0` prior cards clears `esys_exec_roles` to `R3`; unverified child sharing `gnome-shell` lineage hits `R3` via `!same_proc`; Python `_lookup_exec_role` active & `EQ`) — **EXPOSED fifth-order `CRITICAL` `RC-34`** via reverse direction (unverified parent forking child that execs `/usr/bin/dbus-daemon` or `/usr/bin/apt`).
  - **`RC-29` (`L5D_02`):** **CLEANLY CLOSED** (dedicated 64-slot `esys_exec_roles` + 192-slot `exec_roles` + `Kind::Exit -> unregister_exec_role` + `touch_get` keeps all 4 `E_sys` daemons pinned at `R2` `mesh.esys_advisory_only` across `500` `gcc`/`rustc` execs AND `70` transient `E_sys` entries in both Python and live Rust `Pipeline` + `MeshEngine`).
  - **`RC-30` (`L5D_03`):** **CLEANLY CLOSED** (5 repeated rejected cross-plane `Network` moves onto full 6-slot `Network` fail closed as pure no-ops in BOTH Adaptive `R4` and Strict `R4` `4.8200`, while a genuinely stronger `Network(7.5)` move cleanly evicts & moves without double-counting).
  - **`RC-31` (`L5D_04` Part A):** **CLOSED** on primary-plane preservation (`Memory`/`Network`/`Static` never overwritten into `Plane::Kernel`; live `Pipeline` `MemfdExec`+`SensitivePersistence` -> `R3`, `fw.feed`+`sensor.credential_egress` -> `R3`, cold-learner solo `fusion.major` preserved at `R2`) — **EXPOSED fifth-order `HIGH` `RC-36`** in `service.rs:1590` (`has_primary_card` drops live Tier-Zero Cloud IMDS `fusion.major` whenever `fusion.suspicion` co-occurs on a warmed desktop!).
  - **`RC-32` (`L5D_05` Part A):** **CLOSED** on synthetic->lineage merge (`+2 s <= 3 s` merges to `R3` `3.9981`; `+4 s` and `+3600 s` drop stale `Memory(6.0)` cleanly to `R1` `1.6864`) — **EXPOSED fifth-order `HIGH` `RC-35`** on post-merge `(pid, 0)` lookup in `pid_index_latch`/`pid_index_cold` (`is_synthetic == false` bypasses `UNVERIFIED_PID_TTL_NS` -> 1h recycled PID hits FALSE `R4` AND recycled malware inherits `E_sys` `R2`!).
  - **`RC-33` (`L5D_06`):** **CLEANLY CLOSED** (live `Event::program_load(uid=0)` + live `service.rs:1494-1525` calls `host.mark_degraded()`, `mesh.ingest(Plane::Integrity, hard_invariant: true, telemetry_loss: true)`, and `pipeline.suspend_learning()` strictly before `continue;`; `mesh.resume_learning()` inside `maybe_recover_degraded` preserves `hard_integrity_frozen` synchronously with live desktop `monitor.py`).

---

## 2. Programmatic SHA-256 Disjointness Proof (`overlap == 0`)

Every Law 5d probe (`L5D_01`–`L5D_12`) was programmatically verified inside `research/hearthmesh_v1/redteam/rt_law5d_harness.py` against **all 104 prior digests** under both canonical JSON and corpus-schema SHA-256 hashing:

- **Prior unique corpus digests (`s7_ablation_kvm.json`):** `26` (`T01`–`T14`, `B01`–`B12`)
- **Prior unique Law 4 digests (`rt_law4_results.json`):** `28` (`RT01`–`RT28`)
- **Prior unique Law 5 digests (`rt_law5_results.json`):** `18` (`L5_01`–`L5_18`)
- **Prior unique Law 5b digests (`rt_law5b_round3_h10_results.json`):** `16` (`L5B_01`–`L5B_16`)
- **Prior unique Law 5c digests (`rt_law5c_round4_h11_results.json`):** `16` (`L5C_01`–`L5C_16`)
- **Combined unique prior digests:** **`104`**
- **New Law 5d unseen probe digests:** **`12`** (`L5D_01`–`L5D_12`, all 12 unique)
- **SHA-256 overlaps:** **`0`** (`overlap_count == 0`, enforced by hard `assert`)
- **Synthetic safety compliance (Law 7):** 100% synthetic telemetry, RFC 5737 TEST-NET IPs (`192.0.2.44`, `198.51.100.{41..64,88}`, `203.0.113.77`), synthetic PIDs/inodes/peer tokens; zero live malware; zero network I/O (`docker run --network none`); strictly read-only against `HearthAV/`.

---

## 3. Complete Law 5d Unseen Generalization Probe Matrix (Live Python vs Live Compiled Rust)

Executed via:
```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5d_harness.py
```
Artifacts:
- Harness: `research/hearthmesh_v1/redteam/rt_law5d_harness.py`
- Machine-readable results: `research/hearthmesh_v1/redteam/rt_law5d_results.json`

| Probe ID | Category | SHA-256 (12) | Python (max / fin / logE / cues / wakes) | Rust (max / fin / logE / cues / wakes) | Parity | Status | Root Causes |
|---|---|---|---|---|---|---|---|
| `L5D_01_RC28_LIVE_REVOCATION_CHILD_ISOLATION_AND_SHARED_LINEAGE_ESYS_LAUNDERING` | `rc28_verify_and_rc34_critical_bypass` | `873b3f098cbc` | R4 / **R2** / 2.7559 / 4 / 1 (`dbus=R2 @ 10.40`, `apt=R2 @ 2.76`) | R4 / **R2** / 2.7559 / 4 / 1 (`Pipeline: R4->R2 @ 5.94`) | `EQ` | **FAIL** | **`RC-34`** |
| `L5D_02_RC29_LIVE_ESYS_64_SLOT_ISOLATION_EXIT_UNREGISTER_AND_TOUCH_GET` | `rc29_positive_verification` | `810e9d2f2219` | R2 / R2 / 3.8550 / 0 / 0 | R2 / R2 / 3.8550 / 0 / 0 (`all 4 daemons R2`) | `EQ` | **PASS** | — |
| `L5D_03_RC30_LIVE_MONOTONIC_CROSS_PLANE_NOOP_ADAPTIVE_AND_STRICT` | `rc30_positive_verification` | `0c2725f6d8a3` | R4 / R3 / 4.1241 / 0 / 0 (`Strict 5x R4 @ 4.82`) | R4 / R3 / 4.1241 / 0 / 0 (`Strict 5x R4 @ 4.82`) | `EQ` | **PASS** | — |
| `L5D_04_RC31_PRIMARY_PLANE_SPECIFICITY_AND_SERVICE_RS_SUSPICION_DROPS_IMDS_MAJOR` | `rc31_verify_and_rc36_high_imds_drop` | `3058412368fd` | R3 / R3 / 4.1427 / 2 / 2 | R3 / R3 / 4.1427 / 2 / 2 (`IMDS: R0 skipped!`) | `EQ` | **FAIL** | **`RC-36`** |
| `L5D_05_RC32_BARE_PID_TTL_BOUNDARY_AND_POST_MERGE_NON_SYNTHETIC_TTL_BYPASS` | `rc32_verify_and_rc35_high_pid_reuse` | `205010640a65` | **R4** / **R2** / 6.0279 / 2 / 2 (`vecA=R4`, `vecB=R2`) | **R4** / **R2** / 6.0279 / 2 / 2 (`vecA=R4`, `vecB=R2`) | `EQ` | **FAIL** | **`RC-35`** |
| `L5D_06_RC33_LIVE_ROOT_UID_ROGUE_BPF_SYNC_AND_DEGRADED_RECOVERY_GUARD` | `rc33_positive_verification` | `da17873533f9` | R5 / R0 / 0.0000 / 1 / 1 (`service+monitor OK`) | R5 / R0 / 0.0000 / 1 / 1 (`uid=0 BPF -> R5`) | `EQ` | **PASS** | — |
| `L5D_07_UNSEEN_STRICT_BENIGN_DESKTOP_JOURNALD_DBUS_FIREFOX_WEBGPU_WASM` | `unseen_benign_strict_desktop` | `d3ccc37fefbb` | R2 / R1 / 1.4816 / 16 / 8 | R2 / R1 / 1.4816 / 16 / 8 | `EQ` | **PASS** | — |
| `L5D_08_UNSEEN_STRICT_BENIGN_DPKG_APT_KERNEL_UPGRADE_AND_RSYNC_NAS_SYNC` | `unseen_benign_strict_maintenance` | `ae066a8c309a` | R2 / R2 / 2.2707 / 25 / 7 | R2 / R2 / 2.2707 / 25 / 7 | `EQ` | **PASS** | — |
| `L5D_09_UNSEEN_APT_SUPPLY_CHAIN_NPM_PIP_CHILD_LINEAGE_MEMFD_C2` | `unseen_apt_supply_chain` | `5d8125a75bf3` | R4 / R4 / 7.4267 / 0 / 0 | R4 / R4 / 7.4267 / 0 / 0 | `EQ` | **PASS** | — |
| `L5D_10_UNSEEN_APT_48H_ULTRA_SLOW_STAGING_DORMANT_20H_CROSS_PID_CANARY_C2` | `unseen_apt_48h_ultra_slow` | `9553eaaf67be` | R4 / R4 / 6.9496 / 4 / 2 | R4 / R4 / 6.9496 / 4 / 2 | `EQ` | **PASS** | — |
| `L5D_11_UNSEEN_BATTERY_AC_TOGGLE_STORM_VOI_BUDGET_AND_L2_SRAM_CEILING` | `unseen_voi_battery_ac_toggle` | `86e5bdcac063` | R1 / R1 / 1.8718 / 85 / 85 (`28` post-toggle wakes) | R1 / R1 / 1.8718 / 85 / 85 (`514,560 B`) | `EQ` | **PASS** | — |
| `L5D_12_UNSEEN_EXEC_ROLES_TRANSITION_STORM_UNREGISTER_AND_ADVERSARIAL_FUZZ_PARITY` | `unseen_boundary_fuzz_parity` | `9d7f0930014f` | R4 / R2 / 3.8551 / 6 / 2 | R4 / R2 / 3.8551 / 6 / 2 | `EQ` | **PASS** | — |

---

## 4. Numbered Fifth-Order Root Causes (`RC-34` – `RC-36`)

### RC-34 — Shared-Lineage Child `fork()` + `execve("/usr/bin/dbus-daemon")` Permanently Launders `E_sys` Containment Immunity (`R2` Cap) & `BenignRole::Pkg` (`0.35x` Discount) Onto Unverified Parent `/tmp/implant`
- **Severity:** `CRITICAL`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:525-567, 1369-1391`
  - `HearthAV/src/monitoring/hearth_mesh.py:512-542, 1338-1358`
  - `HearthAV/core/crates/hearth-fusion/src/graph.rs:484-489`
- **Root-Cause Defect (demonstrated end-to-end in `L5D_01` across live Python, live Rust `MeshEngine`, AND live Rust `hearth_fusion::Pipeline` + `H12 service.rs`):**
  `EntityState` is **lineage-scoped** (`lineage_id` is shared between a tainted parent `P1` and its forked child `P2` via `hearth-fusion/src/graph.rs:485`: `if source.origin != 0 && source.origin <= e.ts { child.lineage = parent.lineage.clone(); }`), whereas executable provenance (`E_sys` / `BenignRole`) is strictly **process-scoped** `(pid, start_ns)`.
  In `H12`, `register_exec_role(pid, start_ns, verified_path)` resolves `mapped_key` from `pid_index_latch`/`pid_index_cold` for `(pid, start_ns)` and **unconditionally overwrites `ent.esys_protected = new_esys` and `ent.benign_role = new_benign` on the shared lineage entity `ent` WITHOUT checking `ent.last_pid == pid && ent.last_start_ns == start_ns`!**
  An unprivileged (`uid = 1000`) implant `P1` (`/tmp/implant`, `pid=5110, start=51010`) exploits this in 5 trivial syscalls (zero root, zero path spoofing):
  1. `P1` runs `MemfdExec` (`l.origin != 0`, creates lineage `L`, `ent(L).last_pid = 5110`).
  2. `P1` forks child `P2` (`pid=5111, start=51011`, inherits the exact same `lineage = L`!).
  3. `P2` triggers any minor card (e.g., `fw.uncategorized` -> pins `(5111, 51011) -> L` in `pid_index_latch`).
  4. `P1` emits any card (e.g., `sensor.persistence_write` -> restores `ent(L).last_pid = 5110, last_start_ns = 51010`, hitting **`R4`**).
  5. `P2` executes `/usr/bin/dbus-daemon --version` (or `/usr/bin/pipewire --version`, any world-executable verified `E_sys` binary!) and exits!
     - `service.rs:1581` calls `mesh.register_exec_role(5111, 51011, "/usr/bin/dbus-daemon")`.
     - `mod.rs:531-535` (`hearth_mesh.py:520-525`) finds `mapped_key = L` and sets **`ent(L).esys_protected = true`** while **`ent(L).last_pid` remains `5110` (`P1`)**!
     - `P2` exits (`unregister_exec_role(5111, 51011)` does not clear `ent(L).esys_protected`).
  6. Now **`P1` (`/tmp/implant`, `pid=5110, start=51010`)** satisfies **`same_proc == true`** (`5110 == ent.last_pid && 51010 == ent.last_start_ns`) at `mod.rs:1369-1371` (`hearth_mesh.py:1338-1342`)! Its subsequent multi-plane attack never enters `else if !same_proc` and **permanently inherits `ent(L).esys_protected = true`!**
- **Observed Live Results (`L5D_01`, 100% `EQ` Rust & Python):**
  - **Live Rust `Pipeline` + `H12 service.rs` + `MeshEngine`:** Unverified `/tmp/implant` hits **`R4` (`mesh.r4_corroborated_heal`, `log_e = 5.4204`)** pre-launder; after child `P2` runs `/usr/bin/dbus-daemon` & exits, parent `/tmp/implant`'s `fw.feed` C2 (`log_e = 5.9437`) is **downgraded `R4 -> R2` (`mesh.esys_advisory_only`)**!
  - **Engine-Level (BOTH Python & Rust):** 5-plane `/tmp/implant` with hard honeyfile canary + `Immune` impact (`log_e = 10.3955`, `['deception', 'immune', 'kernel', 'memory', 'network']`) is **permanently capped at `R2` (`mesh.esys_advisory_only`)**!
  - **Variant B2 (`BenignRole::Pkg` Discount Laundering, BOTH Python & Rust):** Child `P7` running `/usr/bin/apt --version` launders `ent.benign_role = Pkg` (`0.35x` discount) onto unverified parent `P6`, collapsing `Static(5.4) + Network(5.4)` from **`R3` (`3.893`) -> `R2` (`2.7559`)**!
- **Architectural Root-Cause Fix (Zero Band-Aids):**
  1. **Never allow a different PID's `register_exec_role` call to grant or overwrite `esys_protected` / `benign_role` on a shared lineage entity whose active process is a different PID:** In `register_exec_role(pid, start_ns, verified_path)` (both `mod.rs:531-567` and `hearth_mesh.py:520-542`), ONLY mutate `ent.esys_protected` and `ent.benign_role` when `ent.last_pid == pid && ent.last_start_ns == start_ns`!
  2. **Even cleaner & stronger invariant:** Make `esys_protected` and `benign_role` evaluation strictly **process-bound** inside `ingest()`:
     - When `obs.pid > 1`: NEVER let a lineage entity retain `esys_protected = true` unless `effective_obs_role.is_esys()` is verified for `(obs.pid, obs.start_ns)` on this observation (or `same_proc` holds AND `ent` was set by an inline `obs.benign_role = Esys` for the exact same `(pid, start_ns)` without any intermediate cross-PID mutation — which #1 guarantees!).
     - Additionally, when `register_exec_role(pid, start_ns, verified_path)` is called for `(pid, start_ns)` on a **shared lineage** where `ent.last_pid != pid`, it MUST update ONLY `esys_exec_roles`/`exec_roles` (leaving `ent` owned by `ent.last_pid` completely untouched!). That way, if `P2` (`dbus-daemon`) itself emits a card later, `lookup_exec_role(P2)` protects `P2` (`R2`), while `P1` (`/tmp/implant`) can NEVER inherit `P2`'s `E_sys` or `Pkg` role!
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5d_harness.py` (`L5D_01`).

---

### RC-35 — `resolve_entity_key` Bare-PID `(pid, start_ns = 0)` Lookup in `pid_index_latch` / `pid_index_cold` Completely Bypasses `UNVERIFIED_PID_TTL_NS` (`3 s`) Once Mapped to Any Non-Synthetic Lineage -> 1-Hour Recycled PID False `R4` & `E_sys` Immunity Hijack
- **Severity:** `HIGH`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:847-863, 1349-1361`
  - `HearthAV/src/monitoring/hearth_mesh.py:769-785, 1319-1329`
- **Root-Cause Defect (demonstrated in `L5D_05` across BOTH live Python and live compiled Rust):**
  While `H12` added `UNVERIFIED_PID_TTL_NS` (`3 s`) to the `lineage_id > 0` synthetic->lineage merge branch (`mod.rs:811-815`) and previously had a reset in `ingest()` when `ent.is_synthetic == true` (`mod.rs:1350-1361`), **`resolve_entity_key` (`mod.rs:847-863`, `hearth_mesh.py:769-785`) NEVER enforces `UNVERIFIED_PID_TTL_NS` when an unverified bare-PID event (`obs.lineage_id == 0 && obs.pid > 0 && obs.start_ns == 0`) hits an existing `(obs.pid, 0)` mapping in `pid_index_latch` or `pid_index_cold` pointing to a non-synthetic lineage (`ent.is_synthetic == false`)!**
  This occurs immediately after ANY legitimate `<= 3 s` `RC-32` bare-PID -> lineage merge (Case 1 of `L5D_05`) OR any observation carrying `(pid > 0, start_ns == 0, lineage_id > 0)`:
  - **Vector A (False `R4` Disruption on Innocent Recycled PID 1 Hour Later):**
    - `t0`: Bare PID `(5501, start_ns=0, lineage=0)` latches `Memory(6.0)`.
    - `t0 + 2 s` (`<= 3 s` TTL): Legitimate `lineage_id = 550001` merges `synth_ent` (`Static(5.4)` -> `R3`, `is_synthetic = false`, pins `pid_index_latch[(5501, 0)] = 550001`).
    - `t0 + 2 s + 3600 s` (**1 hour later `>> 3 s` TTL**): Innocent recycled PID `5501` emits a bare-PID `(5501, 0, lineage=0)` `Network(5.4)` alert.
    - `resolve_entity_key` returns `(550001, false)` with zero TTL check; `ingest()` skips bare-PID reset because `ent.is_synthetic == false`.
    - **Observed Live Result (Python & Rust):** Innocent 1-hour-old recycled bare PID hits **FALSE `R4` (`mesh.r4_corroborated_heal`, `log_e = 6.1361`, `planes = ['memory', 'network', 'static']`)**!
  - **Vector B (`E_sys` Containment Immunity Hijack on Recycled Bare PID 1 Hour Later):**
    - `t0`: Bare-PID `E_sys` entity `(5504, start_ns=0, lineage=550004, benign_role="esys")` emits `Memory(5.2)` (`pid_index_latch[(5504, 0)] = 550004`, `last_pid = 5504, last_start_ns = 0`).
    - `t0 + 3600 s` (**1 hour later**): Recycled bare-PID malware `(5504, 0, lineage=0)` emits `Network(5.4)` + `Static(5.4)`.
    - `resolve_entity_key` routes malware into `550004`; `same_proc` evaluates `(5504 == 5504 && 0 == 0) == true`!
    - **Observed Live Result (Python & Rust):** 3-plane malware (`log_e = 6.0279`) **permanently inherits `esys_protected = true` -> capped at `R2` (`mesh.esys_advisory_only`)**!
- **Architectural Root-Cause Fix:**
  Inside `resolve_entity_key` (`mod.rs:847-863` and `hearth_mesh.py:769-785`), whenever `obs.lineage_id == 0 && obs.pid > 0 && obs.start_ns == 0`:
  - Check the target entity's `last_seen_ns` (whether found in `latch` or `cold`, regardless of `is_synthetic`!).
  - If the entity is missing OR (`ent.last_seen_ns > 0 && raw_ts.saturating_sub(ent.last_seen_ns) > UNVERIFIED_PID_TTL_NS`):
    - Evict `(obs.pid, 0)` from BOTH `pid_index_latch` and `pid_index_cold`!
    - Allocate a **fresh** synthetic key (`synthetic_pid_key(obs.pid, 0)` with clean state, resetting any stale synthetic entity in `latch`/`cold`) so an unverified bare PID can NEVER bind to ANY entity (synthetic OR real lineage) older than `UNVERIFIED_PID_TTL_NS` (`3 s`)!
  - Likewise, in `store_entity` / `resolve_entity_key`, when `obs.lineage_id > 0 && obs.start_ns == 0 && obs.pid > 0`, avoid permanently pinning `(pid, 0)` into `pid_index_latch` past `UNVERIFIED_PID_TTL_NS` (or enforce the exact same `3 s` TTL check on every `(pid, 0)` read!).
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5d_harness.py` (`L5D_05`).

---

### RC-36 — `service.rs:1590` `has_primary_card` Misclassifies Zero-Evidence Advisory Cards (`"fusion.suspicion"`, `"fw.shadow"`) as Primary Cards, Silently Dropping Live Tier-Zero Cloud IMDS (`169.254.169.254`) `fusion.major` Alerts From `R3` (`3.6796`) to `R0` (`0.0`, `skipped_fastpath = true`)
- **Severity:** `HIGH`
- **Citations:**
  - `HearthAV/core/bins/hearthd/src/service.rs:1590-1597`
  - `HearthAV/core/crates/hearth-fusion/src/lib.rs:451-508`
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:1469-1503`
- **Root-Cause Defect (demonstrated live in `L5D_04` via compiled Rust `hearth_fusion::Pipeline::feed_with_context` + live `H12 service.rs:1590` + `MeshEngine`):**
  To fix `RC-31`, `H12` added at `service.rs:1590-1595`:
  ```rust
  let has_primary_card = cards.iter().any(|c| c.rule != "fusion.major");
  for c in cards {
      ...
      if !(has_primary_card && c.rule == "fusion.major") {
          let mesh_verdict =
              mesh.ingest_fusion_card_with_path(&c, verified_pkg_path.as_deref());
  ```
  However, `hearth_fusion::Pipeline::feed_with_context` (`lib.rs:457-463`) emits **`"fusion.suspicion"`** whenever `unusual` (`p < 0.01`, normal on any warmed desktop learner after ~1 week of baseline!) AND can emit **`"fw.shadow"`** on preview rules. Inside `MeshEngine::ingest_fusion_card_with_path` (`mod.rs:1502`), BOTH `"fusion.suspicion"` and `"fw.shadow"` fall through to the wildcard arm `_ => (Plane::Kernel, Tactic::Execution, 1.0, false, false)` -> **`e_val = 1.0`** -> **Tier-0 fastpath skip (`R0`, `skipped_fastpath = true`, `0.0` evidence!)**.
  When an isolated AI agent (`zone_id = 1`) hits an ordinary `Reason::Zone` denial (`agent.denied`, putting `Rule::Zone` on 60s cooldown with `last_major == 0`), and 2 seconds later attempts **Tier-Zero AWS/GCP/Azure/Alibaba Cloud IMDS credential theft (`169.254.169.254:80`, `rules::tier_zero(&e) == true`)**:
  1. `Pipeline::feed_with_context` emits **`cards = ["fusion.suspicion", "fusion.major"]`** (`p = 0.0071 < 0.01`, `score = 6.93`).
  2. `service.rs:1590` evaluates `cards.iter().any(|c| c.rule != "fusion.major")` -> **`true`** solely because `"fusion.suspicion"` is present!
  3. `"fusion.suspicion"` is ingested with `e_val = 1.0` -> **`R0` (`skipped_fastpath = true`, `log_e = 0.0`)**.
  4. **`"fusion.major"` (`score = 6.93`) is skipped completely!**
  - **Observed Live Result (`L5D_04`):** Tier-Zero Cloud IMDS credential theft drops from **`R3` (`mesh.r3_corroborated_stasis`, `log_e = 3.6796`, corroborating `Network + Kernel`)** to **`R0` (`mesh.none`, `log_e = 0.0`, `skipped_fastpath = true`)**!
- **Architectural Root-Cause Fix:**
  In `service.rs:1590`, define `has_primary_card` exclusively over **scoring physical primary rules** (excluding derived `"fusion.major"` and non-scoring zero-evidence advisory cards `"fusion.suspicion"` and `"fw.shadow"`):
  ```rust
  let has_primary_card = cards
      .iter()
      .any(|c| !matches!(c.rule, "fusion.major" | "fusion.suspicion" | "fw.shadow"));
  ```
  (Or expose a `pub const fn MeshEngine::is_scoring_primary_card(rule: &str) -> bool` helper in `hearth-fusion::mesh` so `service.rs` and `ingest_fusion_card_with_path` share a single source of truth that can never drift!)
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law5d_harness.py` (`L5D_04`).

---

## 5. What Held Up Strongly in `H12` (Verified Passing Controls — 9 / 12 Probes + 100% Parity)

1. **100% Rust `<->` Python Engine Parity (`12 / 12 EQ` in Law 5d; `90 / 90 EQ` across Rounds 1–5):** Zero verdict, `log_e`, active-plane, tactic, cue, wake, or table-cardinality divergences across all 12 probes — including the `exec_roles` transition storm & `u64::MAX`/`NaN`/`±Inf`/`ts=0` fuzz probe (`L5D_12`).
2. **`RC-29` (`L5D_02` — PASS, `EQ`):** All 4 `E_sys` daemons (`gnome-shell`, `pipewire`, `Xorg`, `dbus-daemon`) stayed pinned at `R2` (`mesh.esys_advisory_only`) across `500` `/usr/bin/gcc` + `/usr/bin/rustc` `Exec` (with and without `Kind::Exit -> unregister_exec_role`) AND across `70` transient `E_sys` entries via `touch_get`, in BOTH Python and live compiled Rust `Pipeline` + `MeshEngine`.
3. **`RC-30` (`L5D_03` — PASS, `EQ`):** All 5 repeated rejected cross-plane `Network` moves failed closed as pure no-ops in BOTH Adaptive (`R4`, `Memory` & `Static` intact) and Strict (`R4`, `4.8200` across all 5 moves), while a genuinely stronger `Network(7.5)` move admitted cleanly.
4. **`RC-33` (`L5D_06` — PASS, `EQ`):** Live `Event::program_load(uid=0)` + live `service.rs:1494-1525` synchronously invokes `host.mark_degraded()`, `mesh.ingest(Plane::Integrity, hard_invariant: true, telemetry_loss: true)`, and `pipeline.suspend_learning()` strictly before `continue;`, resisting `resume_learning()` across `DEGRADED_RECOVERY` in lockstep with live desktop `monitor.py`.
5. **Unseen `Strict`-Mode Benign Desktop & Maintenance Workflows (`L5D_07`, `L5D_08` — `2 / 2 PASS`, `2 / 2 EQ`):** Zero false `R3+` disruptions across 4 waves of `/usr/bin/dbus-daemon`, `/usr/bin/wireplumber`, `/usr/bin/firefox` WebGPU/WASM JIT, `/usr/bin/systemd-journald`, `/usr/bin/apt`, `/usr/bin/dpkg` kernel-image upgrade, and `/usr/bin/rsync` encrypted NAS sync (`max_level = R2`).
6. **Unseen Novel AI-APT Multi-Stage Chains (`L5D_09`, `L5D_10` — `2 / 2 PASS`, `2 / 2 EQ`):**
   - Supply-chain child spawned inside `/usr/bin/cargo` (`Build`) lineage dropped parent discount via `!same_proc`, hitting **`R3`** (`5.3382`) on `memfd`+C2 and **`R4`** (`7.4267`) on persistence.
   - 48-hour ultra-slow APT staged inode survived 20h dormancy + 200 cold-tier flood writes, transferred cross-PID at 20h (**`R3`**, `3.6575`), and escalated to **`R4`** (`6.9496`, 4 planes) at 48h on honeyfile canary + RFC 5737 C2 egress.
7. **Mixed Battery `<->` AC Toggle VoI Budget & L2 SRAM Ceiling (`L5D_11` — PASS, `EQ`):** Battery emergency reserve floor admitted `WallEgressHold` pre- and post-toggle; AC->Battery switchback clamped tokens immediately (`28` wakes across 60s steady storm, well within `<= 35` ceiling, zero AC token smuggling); `fixed_memory_bytes() = 514,560 B` (`502.50 KiB <= 512 KiB`).
8. **Boundary & Fuzz Parity Stress (`L5D_12` — PASS, `EQ`):** Rapid `Esys -> Pkg -> None -> Esys -> Build -> unregister -> Xorg` transitions, non-canonical path rejections, PID 1 non-revocation invariant, anti-echo, forged nonces, and `u64::MAX`/`NaN`/`±Inf`/`ts=0` achieved 100% bit-exact parity.

---

## 6. Read-Only Authority Verification

Verified zero modifications to `HearthAV/` and all non-`redteam/` paths (`git status --short HearthAV/` is completely empty). All Law 5d audit deliverables reside strictly inside `research/hearthmesh_v1/redteam/`:
- `research/hearthmesh_v1/redteam/rt_law5d_harness.py`
- `research/hearthmesh_v1/redteam/rt_law5d_results.json`
- `research/hearthmesh_v1/redteam/H12_LAW5D_AUDIT.md`
