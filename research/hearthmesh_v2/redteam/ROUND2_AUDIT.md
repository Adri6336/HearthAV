# HearthMesh v2 — Round 2 Independent Red-Team Audit (Law 5 Unseen Generalization)

- **Branch:** `research/hm2/redteam-r2` (branched from `80e8a68`)
- **Scope:** Strict read-only Law 4 re-verification + Law 5 unseen generalization audit over live Python (`HearthAV/src/monitoring/hearth_mesh*.py`) and live compiled `--release` Rust (`HearthAV/core/crates/hearth-fusion` inside `--network none hearthav-lab:phase3`, `$HOME/.cargo` read-only at `/opt/cargo_cache`, `HearthAV/core` read-only at `/work/core`).
- **Artifacts:** [round2_audit.py](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/research/hearthmesh_v2/redteam/round2_audit.py), [round2_results.json](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/research/hearthmesh_v2/redteam/round2_results.json)
- **Law 5 Verdict:** **`REVISE`**

> [!IMPORTANT]
> **`HearthAV/` & Round 1 Integrity:** `git status --short HearthAV/` is **100% empty** (strictly read-only). Round 1's committed `round1_results.json` and `ROUND1_AUDIT.md` were NOT modified (Round 1 re-verification wrote exclusively to `/tmp/round1_r2_verify.json`). All fixtures are benign synthetic data (RFC 2606, mock keys).

---

## 1. Executive Summary

| Gate | Result | Target | Status |
| :--- | :---: | :---: | :---: |
| Round 1 Replay Re-verification (`round1_audit.py`) | **`34 / 34` `EQ` parity**, `max \|Δlog_e\| = 0.0000` | `34 / 34`, `0.0000` drift | **PASS** |
| Round 1 Special Suites Re-verification | **`12 / 12` PASS** (`p99 = 5.022 µs`, `RAM = 603,392 B`) | `12 / 12` | **PASS** |
| Round 2 SHA-256 Disjointness | **`0` overlap / `16` probes vs `102` prior** (`42` v2 dev + `26` v1 corpus + `34` Round 1 replay) | `0` overlap | **PASS** |
| `EVSI-Cue v2` Full `5 × 7 × 2 = 70` Matrix | **`max \|Py - Rs\| = 0.000000`** | `< 1e-6` | **PASS** |
| Benign Multi-Tool Twin (`RT2B_15`, 150 events) | **`0.00%` FPR** (`max_level = 0`, `r2_plus = 0` in Py & Rs) | `0.00%` FPR | **PASS** |
| Mixed Cluster + Deputy + Checkpoint 5,000-event Stress (`RT2B_16`) | Rust **`p50 = 3.28 µs` / `p99 = 5.66 µs`**, **`RAM = 603,392 B`**, `5/5` ckpt RTs; Python `p50 = 246.41 µs` / `p99 = 425.95 µs`, `5/5` ckpt RTs | `p99 <= 50 µs`, `RAM <= 655,360 B` | **PASS** |
| Round 2 Findings (Automated / Auditor-Assessed) | Automated: `0 CRIT · 0 HIGH · 15 MED · 1 LOW` (`16` assertions)<br>Deduplicated Root Causes: **`2 HIGH · 4 MED · 1 LOW` (`RC2-01`..`RC2-07`)** | `0 CRIT / HIGH / MED` | **FAIL (`REVISE`)** |

> [!WARNING]
> **Why `REVISE` despite `34/34` Round 1 pass:** All core Blue-Team fixes from Round 1 hold under direct replay AND under most unseen variants (`OOE` 15/15 matrix, non-`pid=1` `E_sys` live laundering, 64-escalated flood, expired escalated eviction, 3p/4p Strict boundaries, coalesced low-SoC warm-CPU bursts, telemetry extreme clamps, full 70-cell EVSI matrix, mode cycling, calibrator bounds/exemptions, `TAINT_IO_URING` `1.49` vs `1.50`, benign twins, and `p99 = 5.66 µs` mixed stress). However, unseen **checkpoint validation**, **double round-trip persistence**, **weak-tactic e-detector gating**, and **malformed static-plane cue sanitization** probes uncovered **2 `HIGH` checkpoint-based `R3` escalation bypasses** (`RC2-01`, `RC2-02`) and **4 `MED` parity/persistence defects** (`RC2-03`..`RC2-06`).

---

## 2. Per-Probe Matrix (`RT2B_01` .. `RT2B_16`)

| Probe ID | Attacks | Python | Rust | Parity / Result | Status |
| :--- | :---: | :--- | :--- | :--- | :---: |
| `RT2B_01_OOE_LOW_E_MATRIX` | `RC-01` | `15/15` role×mode×`esys` exact; `nan`/`neg5`/`inf` static → **`[cue.deep_probe]`** | `15/15` role×mode×`esys` exact; `nan`/`neg5`/`inf` static → **`[]` (skipped)** | `15/15` `EQ`; `5/6` bad-`e` diff | **FAIL (`RC2-05`)** |
| `RT2B_02_CLUSTER_NONPID1_ESYS_AND_EXEC_TX` | `RC-02` | `dbus`/`gnome-shell`/`hearthd`/`pid=1`/`pid=0`/`tx_esys_canary_child` all `L1` (`1.4586`); unpriv→esys tx stays `L3` | Identical across all `9/9` sub-cases | `9/9` `EQ` | PASS |
| `RT2B_03_CLUSTER_ESCALATED_64_FLOOD` | `RC-03` | `hot=64`, `cold=63`; victim `0xC33F` survives (`L3 mesh.r3_cluster_swarm`) | Identical `v65` & `victim_alive`; `603,392 B` | `EQ`, bounded `<= 64` | PASS |
| `RT2B_04_CLUSTER_EXPIRED_ESCALATED_EVICTION` | `RC-03` | Fresh `3p` evicts expired (`L3`); old `0xE400` resets (`L0`); `24h±1ms` = `2.2039` / `0.0` | Identical across all fields | `EQ` | PASS |
| `RT2B_05_CLUSTER_3P_4P_STRICT_BOUNDARY` | `RC-04` | `3p`/`4p` `Adaptive` & `Strict` + 3-PID `cause_key` collision exact | Identical across all `9/9` cases | `9/9` `EQ` | PASS |
| `RT2B_06_MODES_OOE_IOURING_ESYS` | `RC-05` | `Strict`/`Shadow`/`Off` × `esys` exact; `Shadow <= L2`, `Off = L0 []` | Identical across all `6/6` cases | `6/6` `EQ` | PASS |
| `RT2B_07_NESTED_COALESCED_LOW_SOC_WARM` | `RC-06` | `5/5` coalesced 25 ms burst steps (`SoC=0.15`, `78°C`) exact | Identical across all `5/5` steps | `5/5` `EQ` | PASS |
| `RT2B_08_EFUSE_OSCILLATION_AND_EXTREMES` | `RC-07` | Step 2 (`A→B(4.0)→C(1.5)`): **`L1 (1.2795)`**; step 0/ext: `skipped=false` | Step 2: **`L1 (1.4143)`** (`\|Δ\|=0.1348`); step 0/ext: `skipped=true` | **DIFF (`RC2-04`, `RC2-07`)** | **FAIL (`RC2-04`)** |
| `RT2B_09_CHECKPOINT_KEYS_AND_DOUBLE_RT` | `RC-08..10` | 15B rejected, 16B OK, `esys` kept (`L2`); `mt` post-RT `1.3276` (`tactics=3` vs `2`!) | 15B rejected, 16B OK, `esys` kept (`L2`); **`mt` post-RT `L0 (0.8318, tactics=1, [])`** vs `L1 (1.3275, tactics=2, [mem])` | **DIFF (`RC2-03`)** | **FAIL (`RC2-03`)** |
| `RT2B_10_CHECKPOINT_CRAFTED_TAMPER` | `RC-08..10` | Bad bool/inf/bounds/ver/trunc/flip rejected; `hot<=64`, `cold<=64`; **`pid=1` ACCEPTED → `L3 (3.1584)`**; `future_ts` accepted | Ver/trunc/flip rejected; **`pid=1` ACCEPTED** (`eval` ignores → `L1`); **`log_e=100.0` ACCEPTED → `L3 (3.2566)`**; `100` clusters accepted; `future_ts` accepted | **FAIL (`RC2-01`, `RC2-02`, `RC2-06`)** | **FAIL (`RC2-01`, `RC2-02`)** |
| `RT2B_11_TELEMETRY_EXTREMES` | `RC-11` | `14/14` extreme temp/SoC `lambda` exact (`-273.15°C`, `-20.1`, `-20.0`, `110.0/110.1`, `120.0/120.1`, `NaN`/`Inf`) | Identical across all `14/14` cases | `14/14` `EQ` | PASS |
| `RT2B_12_EVSI_70_MATRIX` | `RC-12` | `5 × 7 × 2 = 70` cells | `max \|Py - Rs\| = 0.000000` | `70/70` `EQ` | PASS |
| `RT2B_13_MODE_CYCLE` | `RC-13` | `Adaptive→Shadow→Off→Adaptive` clears cluster & clipboard; keeps latched entity | Identical across all `6/6` checkpoints | `6/6` `EQ` | PASS |
| `RT2B_14_CALIBRATOR_AND_IOURING` | `RC-14` | `[0.85, 1.15]` live scaling, `hard_invariant`/`Integrity`/verified `Deception` exempt, frozen no-op, `TAINT_IO_URING` `1.49→L0`, `1.50→L2` | Identical across all fields | `EQ` | PASS |
| `RT2B_15_BENIGN_MULTI_TOOL` | Twin | `max_level=0`, `r2_plus=0` (`build` last `log_e=0.3157`, `skipped=false`) | `max_level=0`, `r2_plus=0` (`build` last `log_e=0.0`, `skipped=true`) | `0.00%` FPR (fast-path diff `RC2-07`) | PASS (NOTE `RC2-07`) |
| `RT2B_16_MIXED_STRESS_5000` | Perf/RAM | `p50=246.41 µs`, `p99=425.95 µs`, `11` cues, `5/5` ckpt RTs | **`p50=3.28 µs`, `p99=5.66 µs`, `11` cues, `603,392 B`, `5/5` ckpt RTs** | `EQ` cues, within gates | PASS |

---

## 3. Root Causes (`RC2-01` .. `RC2-07`)

### `RC2-01` [`HIGH`*] — Checkpoint `pid=1` Cluster Injection Bypasses `RC-02` in Python (`L3` Laundering) & Is Accepted in Rust
*(Automated script flagged `MED` on validator acceptance; **auditor upgrades to `HIGH`** because live PoC child alert escalates to `L3 mesh.r3_cluster_swarm` in Python.)*
- **Locations:**
  - [hearth_mesh_bridge.py:1123](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/HearthAV/src/monitoring/hearth_mesh_bridge.py#L1123) (`pid <= 0` instead of `pid <= 1`)
  - [hearth_mesh.py:386-391](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/HearthAV/src/monitoring/hearth_mesh.py#L386-L391) (`_SessionCluster.summary()` never filters `rec.pid <= 1`)
  - [checkpoint.rs:531](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/HearthAV/core/crates/hearth-fusion/src/mesh/checkpoint.rs#L531) (`if pid == 0` instead of `if pid <= 1`)
- **Repro (`RT2B_10`):** Signed valid checkpoint containing `[[0xAA13, 100, True, [[911013, 1, "kernel", "credential", 1.9, 100]]]]` is accepted by **both** engines. A single follow-up child alert (`pid=73100, e=4.5, network/exfil_c2`) immediately escalates to **`L3 mesh.r3_cluster_swarm` (`log_e=3.1584`)** in Python, while Rust's `evaluate()` ignores `pid <= 1` and returns **`L1 mesh.r1_silent_cue` (`log_e=1.3578`)**.
- **Fix:** Reject `pid <= 1` in both `verify_and_decode_checkpoint` and `checkpoint.rs:531`, AND filter `rec.pid <= 1` inside Python's `_SessionCluster.summary()`.

### `RC2-02` [`HIGH`*] — Rust Checkpoint Validator Accepts Unbounded Cluster `log_e = 100.0` (50× Cap) → Single-Child `R3` Escalation
*(Automated script flagged `MED`; **auditor upgrades to `HIGH`** because live PoC escalates a single child alert to `L3 mesh.r3_cluster_swarm`.)*
- **Location:** [checkpoint.rs:529-543](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/HearthAV/core/crates/hearth-fusion/src/mesh/checkpoint.rs#L529-L543) vs [hearth_mesh_bridge.py:1127](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/HearthAV/src/monitoring/hearth_mesh_bridge.py#L1127)
- **Repro (`RT2B_10`):** Python rejects `le_v > MAX_CLUSTER_CONTRIB_PER_PID` (`2.0`). Rust accepts `log_e = 100.0` verbatim; a single follow-up child alert (`pid=73200, e=4.5`) immediately returns **`L3 mesh.r3_cluster_swarm` (`log_e=3.2566`)**.
- **Fix:** Reject `log_e > MAX_CLUSTER_CONTRIB_PER_PID` (and check `!log_e.is_finite()` — already covered by `f64_pos`) in `checkpoint.rs:529`.

### `RC2-03` [`MED`] — Double Checkpoint Round-Trip Loses `CauseSlot.primary_tactic` in Rust (`|Δlog_e| = 0.4957`, `L1 → L0`) & Inflates `tactics` in Python (`2 → 3`)
- **Locations:**
  - [checkpoint.rs:292-298](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/HearthAV/core/crates/hearth-fusion/src/mesh/checkpoint.rs#L292-L298) & [checkpoint.rs:466](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/HearthAV/core/crates/hearth-fusion/src/mesh/checkpoint.rs#L466) (omits `primary_tactic` on wire, resets to `0xFF` on import)
  - [hearth_mesh.py:1823](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/HearthAV/src/monitoring/hearth_mesh.py#L1823) (unconditionally populates `tactics={tac}` even when `pe_v = 2.0 < 2.2`)
- **Repro (`RT2B_09`):** Multi-tactic `kernel` entity (`initial_access e=2.0`, `execution e=2.5`, then `credential e=2.5`):
  - No-RT baseline (both engines): **`L1 mesh.r1_silent_cue`, `log_e=1.3275`, `tactics=2`, `cues=['cue.mem_inspect']`**
  - Rust after double RT: **`L0 mesh.none`, `log_e=0.8318`, `tactics=1`, `cues=[]`** (**`|Δlog_e| = 0.4957`!**)
  - Python after double RT: **`L1`, `log_e=1.3276`, `tactics=3`** (inflated from `2` because `pe_v=2.0` gained `{initial_access}` on import!)
- **Fix:** Serialize `primary_tactic` in Rust checkpoint slot records (bump format or use reserved byte) and in Python only set `tactics={tac}` when `pe_v >= 2.2` (or persist exact `tactics_mask` / `tactics` list).

### `RC2-04` [`MED`] — `efuse` `primary_tactic` Threshold Mismatch (`e < 1.75`) Causes `0.1348` `log_e` Drift on Oscillation
- **Locations:** [hearth_mesh.py:1035](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/HearthAV/src/monitoring/hearth_mesh.py#L1035) vs [mod.rs:1776](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs#L1776) & [efuse.rs:1032,1138](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs#L1032)
- **Repro (`RT2B_08` step 2):** Sequence `(0s, recon, 1.0) → (10s, execution, 4.0) → (20s, defense_evasion, 1.5)` on `kernel`. Python drops `primary_tactic` (`''`) because `e_clamped=1.5 < 1.75`, returning **`log_e = 1.2795`**. Rust stores `primary_tactic = DefenseEvasion` unconditionally even with `tactics_mask = 0`, boosting via sequential betting to **`log_e = 1.4143`** (`|Δlog_e| = 0.1348`).
- **Fix:** Align the `e_eff >= 1.75` gate for `primary_tactic` identically in Rust (`efuse.rs`) and Python (`hearth_mesh.py:1035`).

### `RC2-05` [`MED`] — Spurious `cue.deep_probe` on Malformed `NaN` / `-5.0` / `+Inf` Static-Plane Inputs in Python
- **Locations:** [hearth_mesh.py:1487-1489](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/HearthAV/src/monitoring/hearth_mesh.py#L1487-L1489) vs [mod.rs:1475-1479](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs#L1475-L1479)
- **Repro (`RT2B_01`):** `plane="static"`, `e_value = NaN`, `-5.0`, or `+Inf` (no `artifact_ino`): Python maps invalid values to `e_san = 1.0`, misses any fast-path skip, satisfies `1.0 <= e_san < 5.0`, and emits **`["cue.deep_probe"]`**. Rust hits Tier-0 fast-path (`e_raw = 1.0 <= 1.25`) and emits **`[]`**.
- **Fix:** Require `math.isfinite(obs.e_value) and 1.0 <= obs.e_value < 5.0` (and add matching Tier-0 fast-path skip `e_raw <= 1.25 && !hard_invariant && edge_kind == "none" && !telemetry_loss && !out_of_envelope` in Python) so malformed telemetry never triggers expensive scans.

### `RC2-06` [`MED` / `LOW`] — Checkpoint Future Timestamp & Cluster Count Bounds
- **Locations:** [hearth_mesh_bridge.py:1044-1140](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/HearthAV/src/monitoring/hearth_mesh_bridge.py#L1044-L1140), [checkpoint.rs:420,502-547](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/HearthAV/core/crates/hearth-fusion/src/mesh/checkpoint.rs#L502-L547)
- **Repro (`RT2B_10`):** Both Python and Rust accept `saved_boottime_ns = now + 10,000 s` without rejecting implausible future timestamps, and Rust accepts `100` cluster records in a single checkpoint payload (`store()` still enforces `hot <= 64`, `cold <= 64`, so `LOW`). Also `checkpoint.rs:567` calls `clusters.store()` (default `R3_LOG_THRESH`) rather than `store_with_thresh(..., engine.mode.thresholds().2)` in `Strict` mode.
- **Fix:** Reject/clamp future `saved_bt > now_boottime_ns + tolerance` (e.g. `60 s` or monotonic boot check), bound `cl_count <= MAX_CLUSTER_HOT + MAX_CLUSTER_COLD` (`128`), and pass `engine.mode.thresholds().2` to `store_with_thresh` on import.

### `RC2-07` [`LOW` — Informational Parity Note] — Python Lacks Rust's Tier-0 Fast-Path Skip (`e_raw <= 1.25`)
- **Locations:** [mod.rs:1576-1589](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs#L1576-L1589) vs [hearth_mesh.py:1570+](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/HearthAV/src/monitoring/hearth_mesh.py#L1570)
- **Impact:** In `RT2B_15` (`build`, `max_level=0`, `0%` FPR), `RT2B_08` step 0, and `RT2B_01` `half`/`zero`, Python computes `L0` (`0.3157` or `-0.0`, `skipped=false`) while Rust returns `L0` (`0.0`, `skipped=true`). Adding the identical Tier-0 fast-path predicate in Python closes both `RC2-05` and `RC2-07`.

---

## 4. Verification & Final Verdict

- **Verified Strong (PASS):** `34/34` Round 1 replay parity (`0.0000` drift), `12/12` Round 1 special suites, `0` SHA-256 overlap vs `102` prior digests, `70/70` `EVSI-Cue v2` matrix (`0.000000` diff), `15/15` `OOE` low-`e` matrix, non-`pid=1` `E_sys` live laundering resistance, `64`-escalated hot-tier flood resistance, expired escalated eviction, `3p`/`4p` `Strict`/`Adaptive` boundaries, `15B` vs `16B` HMAC key boundary, `14/14` extreme telemetry clamps, `Adaptive→Shadow→Off→Adaptive` cleanup, live calibrator `[0.85, 1.15]` + exempt planes + `TAINT_IO_URING` `1.49` vs `1.50`, `0.00%` benign multi-tool FPR, Rust `p99 = 5.66 µs` (`<= 50 µs`), Rust `RAM = 603,392 B` (`<= 655,360 B`), and `HearthAV/` 100% untouched.
- **Final Law 5 Verdict:** **`REVISE`** — fix `RC2-01`..`RC2-06` (especially the two `HIGH` checkpoint `R3` escalation bypasses in `hearth_mesh_bridge.py` / `hearth_mesh.py` and `checkpoint.rs`), regenerate docs if needed, and re-run both Round 1 and Round 2 suites to earn unconditional `ACCEPT`.
