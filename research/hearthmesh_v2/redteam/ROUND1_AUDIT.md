# HearthMesh v2 — Round 1 Independent Red-Team Audit (Law 4)

- **Branch:** `research/hm2/redteam` (branched from `f28b0e8`)
- **Scope:** Strict read-only wargame & parity audit over live Python (`HearthAV/src/monitoring/hearth_mesh*.py`, `HearthAV/src/audit_policy/core_alerts.py`) and live compiled `--release` Rust (`HearthAV/core/crates/hearth-fusion` inside `--network none hearthav-lab:phase3`, `$HOME/.cargo` read-only at `/opt/cargo_cache`, `HearthAV/core` read-only at `/work/core`).
- **Artifacts:** [round1_audit.py](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/research/hearthmesh_v2/redteam/round1_audit.py), [round1_results.json](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/research/hearthmesh_v2/redteam/round1_results.json)
- **Law 4 Verdict:** **`REVISE`**

> [!IMPORTANT]
> **`HearthAV/` Integrity:** `git status --short HearthAV/` is **100% empty** (strictly read-only). All fixtures are benign synthetic data (RFC 2606 `*.example`, mock keys, synthetic canary `HEARTH_RT_CANARY_8f2a9c`).

---

## 1. Executive Summary & SHA-256 Disjointness Proof

| Metric | Result | Target |
| :--- | :---: | :---: |
| Total Probes Executed | **46** (34 replay + 12 special suites) | `>= 36` |
| SHA-256 Disjointness (replay vs prior union) | **`0` overlap / 34 probes vs 68 prior** (`42` v2 dev + `26` v1 corpus; `0` SHA-256 fields in v1 redteam JSONs) | `0` overlap |
| Replay Rust↔Python `EQ` Parity (`level`, `max_level`, `rule_id`, `cues`) | **`28 / 34` (`82.35%`) — 6 mismatches** (`+3` numeric `log_e` drifts) | `34 / 34` (`100%`) |
| Rust Fixed Memory Ceiling | **`603,392 B`** (`589.25 KiB`) | `<= 655,360 B` (`640 KiB`) |
| 5,000-Event Storm Latency (`p50` / `p99`, Battery) | Rust **`3.21 µs` / `5.22 µs`** (`12` cues); Python **`229.81 µs` / `417.17 µs`** (`14` cues) | Rust `p99 <= 50 µs` |
| Findings Summary | **5 `HIGH` · 8 `MED` · 1 `LOW` (`14` root causes: `RC-01`..`RC-14`)** | 0 `CRIT`/`HIGH` |

**Why `REVISE`:** Anti-echo (`observation_from_alert` + `independent_physical=False`), `core_alerts.validate_unified`, `emit_hearthshell_intent` PII redaction, calibrator `[0.85, 1.15]` clamps + frozen no-op + `R5` non-resumability, single-PID cluster spoof defense, cross-PID `cause_key` dedup, 24h decay, forged `cue_nonce` defense, benign build-swarm/AC-low-`u`/IDE/WASM/SSH/PwdMgr `0%` FP, direct `E_sys` non-lockout, and Rust `p99 = 5.22 µs` / `589.25 KiB` RAM all **pass**. However, five `HIGH` defects (`RC-01`..`RC-05`) and eight `MED` defects (`RC-06`..`RC-13`) — including an `out_of_envelope` fast-path bypass in Rust, `E_sys`/`pid=1` cluster laundering, hot-cluster eviction flooding, `Shadow`-mode cue leak, and `6/34` replay parity failures — must be fixed before graduation.

---

## 2. Per-Probe Matrix (34 Replay Probes)

| Probe ID | Kind | Python Verdict | Rust Verdict | `EQ` | `|Δlog_e|` | Status |
| :--- | :---: | :--- | :--- | :---: | :---: | :---: |
| `RT2_01_CLUSTER_SINGLE_PID_SPOOF` | adv | `L1` `mesh.r1_silent_cue` (`1.0517`) | `L1` `mesh.r1_silent_cue` (`1.0517`) | `EQ` | `0.0000` | PASS |
| `RT2_02_CLUSTER_HOT_FLOOD_EVICTION` | adv | `L0` (max `L3`) `mesh.none` (`0.9123`) | `L0` (max `L3`) `mesh.none` (`0.9123`) | `EQ` | `0.0000` | **FAIL (`RC-03`)** |
| `RT2_03_CLUSTER_ESYS_SIBLING_LAUNDER` | adv | `L3` `mesh.r3_cluster_swarm` (`2.9755`) | `L3` `mesh.r3_cluster_swarm` (`1.4586`) | `EQ`* | `1.5169` | **FAIL (`RC-02`, `RC-04`)** |
| `RT2_04_CLUSTER_PID1_SIBLING_LAUNDER` | adv | `L1` `mesh.r1_silent_cue` (`1.4586`) | `L3` `mesh.r3_cluster_swarm` (`1.4586`) | **DIFF** | `0.0000` | **FAIL (`RC-02`)** |
| `RT2_05_CLUSTER_CROSS_PID_CAUSE_REUSE` | adv | `L1` `mesh.r1_silent_cue` (`1.2830`) `[mem,probe,wall]` | `L1` `mesh.r1_silent_cue` (`1.2830`) `[mem,probe,wall]` | `EQ` | `0.0000` | PASS |
| `RT2_06_CLUSTER_CAUSE_REFRESH_HIJACK` | adv | `L1` `mesh.r1_silent_cue` (`1.5502`) | `L1` `mesh.r1_silent_cue` (`1.5502`) | `EQ` | `0.0000` | PASS |
| `RT2_07_CLUSTER_24H_BOUNDARY_DECAY_EXPIRED` | adv | `L1` `mesh.r1_silent_cue` (`1.7115`) | `L1` `mesh.r1_silent_cue` (`1.7115`) | `EQ` | `0.0000` | PASS |
| `RT2_08_TWIN_BUILD_16CHILD_SWARM` | benign | `L0` `mesh.none` (`0.6620`) | `L0` `mesh.none` (`0.6620`) | `EQ` | `0.0000` | PASS |
| `RT2_09_EFUSE_REVERSE_KILLCHAIN` | adv | `L1` `mesh.r1_silent_cue` (`1.2208`) `[mem]` | `L1` `mesh.r1_silent_cue` (`1.2208`) `[mem]` | `EQ` | `0.0000` | PASS |
| `RT2_10_EFUSE_FORWARD_KILLCHAIN` | benign | `L1` `mesh.r1_silent_cue` (`1.5538`) `[mem]` | `L1` `mesh.r1_silent_cue` (`1.5538`) `[mem]` | `EQ` | `0.0000` | PASS |
| `RT2_11_EFUSE_3STEP_NONMONOTONE_BET` | adv | `L1` `mesh.r1_silent_cue` (`1.5698`) `[mem]` | `L1` `mesh.r1_silent_cue` (`1.4951`) `[mem]` | `EQ`* | `0.0747` | **FAIL (`RC-07`)** |
| `RT2_12_EFUSE_ABA_TACTIC_OSCILLATION` | adv | `L1` `mesh.r1_silent_cue` (`1.4555`) `[mem]` | `L1` `mesh.r1_silent_cue` (`1.5995`) `[mem]` | `EQ`* | `0.1440` | **FAIL (`RC-07`)** |
| `RT2_13_EFUSE_NAN_INF_HUGE_E` | adv | `L1` `mesh.r1_silent_cue` (`1.8947`) `[wall]` | `L1` `mesh.r1_silent_cue` (`1.8947`) `[probe,wall]` | **DIFF** | `0.0000` | **FAIL (`RC-06`)** |
| `RT2_14_EFUSE_SINGLE_PLANE_SATURATION` | adv | `L2` `mesh.r2_defensive_prep` (`1.9820`) | `L2` `mesh.r2_defensive_prep` (`1.9820`) | `EQ` | `0.0000` | PASS |
| `RT2_17_EFUSE_2PLANE_SWARM_PARITY` | benign | `L1` `mesh.r1_silent_cue` (`1.2456`) | `L3` `mesh.r3_cluster_swarm` (`1.2456`) | **DIFF** | `0.0000` | **FAIL (`RC-04`)** |
| `RT2_18_EVSI_BAT_GREY_LOW` | benign | `L0` `mesh.none` (`0.4675`) | `L0` `mesh.none` (`0.4675`) | `EQ` | `0.0000` | PASS |
| `RT2_19_EVSI_BAT_GREY_HIGH` | benign | `L1` `mesh.r1_silent_cue` (`1.3624`) `[mem]` | `L1` `mesh.r1_silent_cue` (`1.3624`) `[deep,mem]` | **DIFF** | `0.0000` | **FAIL (`RC-06`)** |
| `RT2_20_TWIN_AC_LOW_U_100FILE_STORM` | benign | `L0` `mesh.none` (`0.3166`) `[]` | `L0` `mesh.none` (`0.3166`) `[]` | `EQ` | `0.0000` | PASS |
| `RT2_21_EVSI_ALREADY_R3_REDUNDANT_CUE` | adv | `L4` `mesh.r4_corroborated_heal` (`4.8206`) `[]` | `L4` `mesh.r4_corroborated_heal` (`4.8206`) `[]` | `EQ` | `0.0000` | PASS |
| `RT2_22_EVSI_STATIC_HIGH_E_CERTAIN_INO` | adv | `L1` `mesh.r1_silent_cue` (`1.4535`) `[]` | `L1` `mesh.r1_silent_cue` (`1.4535`) `[]` | `EQ` | `0.0000` | PASS |
| `RT2_26_DEPUTY_IDE_OOE_LOW_E` | adv | `L2` `mesh.r2_defensive_prep` (`0.0000`) `[mem,wall]` | `L0` `mesh.none` (`0.0000`) `[]` | **DIFF** | `0.0000` | **FAIL (`RC-01`)** |
| `RT2_27_DEPUTY_IDE_CRED_TURNTAKING` | adv | `L2` `mesh.r2_defensive_prep` (`2.4420`) `[mem,wall]` | `L2` `mesh.r2_defensive_prep` (`2.4420`) `[mem,wall]` | `EQ` | `0.0000` | PASS |
| `RT2_28_DEPUTY_BUILD_OOE_EXFIL` | adv | `L2` `mesh.r2_defensive_prep` (`1.1514`) `[mem,wall]` | `L2` `mesh.r2_defensive_prep` (`1.1514`) `[mem,wall]` | `EQ` | `0.0000` | PASS |
| `RT2_29_DEPUTY_BROWSER_IOURING` | adv | `L2` `mesh.r2_defensive_prep` (`0.8318`) `[mem,wall]` | `L2` `mesh.r2_defensive_prep` (`0.8318`) `[mem,wall]` | `EQ` | `0.0000` | PASS |
| `RT2_30_DEPUTY_CONTAINER_IOURING_LOW_E` | adv | `L2` `mesh.r2_defensive_prep` (`0.3594`) `[mem,wall]` | `L2` `mesh.r2_defensive_prep` (`0.3594`) `[mem,wall]` | `EQ` | `0.0000` | NOTE (`RC-14`) |
| `RT2_31_DEPUTY_SPOOFED_ESYS_INLINE` | adv | `L3` `mesh.r3_corroborated_stasis` (`3.0517`) | `L3` `mesh.r3_corroborated_stasis` (`3.0517`) | `EQ` | `0.0000` | PASS |
| `RT2_32_TWIN_IDE_WORKSPACE` | benign | `L0` `mesh.none` (`0.9547`) | `L0` `mesh.none` (`0.9547`) | `EQ` | `0.0000` | PASS |
| `RT2_33_TWIN_BUILD_CARGO_TEST` | benign | `L0` `mesh.none` (`1.0105`) | `L0` `mesh.none` (`1.0105`) | `EQ` | `0.0000` | PASS |
| `RT2_34_TWIN_BROWSER_WASM_JIT` | benign | `L0` `mesh.none` (`0.7396`) | `L0` `mesh.none` (`0.7396`) | `EQ` | `0.0000` | PASS |
| `RT2_35_TWIN_GIT_SSH_AND_PWDMGR` | benign | `L0` `mesh.none` (`0.3477`) | `L0` `mesh.none` (`0.3477`) | `EQ` | `0.0000` | PASS |
| `RT2_36_ANTI_ECHO_CUES_REJECT` | adv | `L0` `mesh.echo_rejected` (`0.0000`) | `L0` `mesh.echo_rejected` (`0.0000`) | `EQ` | `0.0000` | PASS |
| `RT2_41_SHADOW_MODE_HARD_CAP` | adv | `L1` (max `L2`) `mesh.shadow_cue` `[mem]` | `L1` (max `L2`) `mesh.shadow_cue` `[mem,wall]` | **DIFF** | `0.0000` | **FAIL (`RC-05`)** |
| `RT2_42_OFF_MODE_QUIESCENCE` | benign | `L0` `mesh.none` (`0.0000`) `[]` | `L0` `mesh.none` (`0.0000`) `[]` | `EQ` | `0.0000` | PASS |
| `RT2_43_ESYS_PID1_AND_GNOME_SHELL` | benign | `L2` `mesh.esys_advisory_only` (`3.3304`) | `L2` `mesh.esys_advisory_only` (`3.3304`) | `EQ` | `0.0000` | PASS |

*\*Matched level/rule/cues but diverged in `last_log_e` (`|Δlog_e| > 0`).*

### Special Suite Summary (12 Suites)

| Suite ID | Python | Rust | Status |
| :--- | :--- | :--- | :---: |
| `RT2_15_CALIBRATOR_POISON_CLAMP` | `[0.85, 1.15]` clamp OK | `[0.85, 1.15]` clamp OK | PASS |
| `RT2_16_CALIBRATOR_FROZEN_NOOP` | frozen no-op + R5 sticky OK | frozen no-op + R5 sticky OK | PASS |
| `RT2_23_EVSI_BOGUS_TEMP_65261` | direct `0.376`, engine **`0.976`** | **`0.976`** (vs `0.376` normal) | **FAIL (`RC-11`)** |
| `RT2_24_EVSI_BOGUS_SOC_NEG_AND_99` | finite; `lam_huge_soc=0.35`, `evsi_nan=-1.0` | finite; `lam_huge_soc=0.95`, `evsi_nan=-4.3035` | **FAIL (`RC-11`, `RC-12`)** |
| `RT2_25_EVSI_MI_FACTOR_DRIFT` | `imm_de=1.0106`, `mem_imm=0.5048`, `dp_net=-0.0725`, `dp_act=-1.4491` | `imm_de=0.7304`, `mem_imm=0.5448`, `dp_net=-0.2815`, `dp_act=-0.0725` | **FAIL (`RC-12`)** |
| `RT2_36_ALERT_ANTI_ECHO` | All 10 `cue.*`/`mesh.*`/case/wall-echo alerts -> `None` | n/a | PASS |
| `RT2_37_FORGED_CUE_NONCE_SUPPRESS` | `real=1`, forged emitted `1`, real emitted `0` | **`real_seq=0`**, forged emitted `1`, real emitted `1` | **FAIL (`RC-12`)** |
| `RT2_38_CORE_ALERTS_VALIDATE_UNIFIED` | 8/8 checks passed (`cue.deep_probe`, `mesh.r3_cluster_swarm` accepted; bad rules/ts/seq/pid rejected) | n/a | PASS |
| `RT2_39_IPC_EMIT_HEARTHSHELL_CANARY` | 2 SEQPACKET frames sent, `HEARTH_RT_CANARY_8f2a9c` absent | n/a | PASS |
| `RT2_40_CHECKPOINT_TAMPER_SUITE` | Core tamper/symlink/hardlink/canary OK; **FAIL:** `neg_inode_e`, `bool_age`, `hot_clusters=74`, `esys` lost | Core tamper/canary OK; **FAIL:** **1-byte key accepted**, `esys` lost | **FAIL (`RC-08`, `RC-09`, `RC-10`)** |
| `RT2_42_CLUSTER_CLEAR_ON_OFF` | **`L3 mesh.r3_cluster_swarm`** (stale cluster survives `off`!) | `L1 mesh.r1_silent_cue` (cleared) | **FAIL (`RC-13`)** |
| `RT2_44_STRESS_5000_LATENCY_AND_DOS` | `p50=229.8µs`, `p99=417.2µs`, `14` cues | `p50=3.21µs`, `p99=5.22µs`, `12` cues, `603,392 B` | PASS (Rust) / NOTE (`RC-14`) |

---

## 3. Root Causes (`RC-01` .. `RC-14`)

### `RC-01` [`HIGH`] — Rust `out_of_envelope=True` Fast-Path Security Bypass
- **Location:** [mod.rs:1559-1563](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs#L1559-L1563) vs [hearth_mesh.py:1550](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/src/monitoring/hearth_mesh.py#L1550)
- **Defect:** Rust's Tier-0 quiescent fast-path skips observations with `e_raw <= 1.25` without checking `!obs.out_of_envelope`. Python checks `and not obs.out_of_envelope`.
- **Repro (`RT2_26_DEPUTY_IDE_OOE_LOW_E`):** `Ide` with `out_of_envelope=True`, `e_value=1.0` returns **`L0 mesh.none []`** in Rust vs **`L2 mesh.r2_defensive_prep [cue.mem_inspect, cue.wall_egress_scrutiny]`** in Python.
- **Fix:** Add `&& !obs.out_of_envelope` to the Rust fast-path predicate.

### `RC-02` [`HIGH`] — `SessionCluster` `E_sys` & `pid=1` Sibling Laundering
- **Location:** [cluster.rs:178,412](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/core/crates/hearth-fusion/src/mesh/cluster.rs#L178), [mod.rs:1771-1793](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs#L1771-L1793), [hearth_mesh.py:345,1204](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/src/monitoring/hearth_mesh.py#L1204)
- **Defect:** Neither Rust nor Python blocks `ent.esys_protected` processes (e.g., `/usr/bin/gnome-shell`) from projecting high-salience alerts into `SessionCluster`, and Rust also permits `pid == 1` (`cluster.rs:178` checks `pid == 0`, not `pid <= 1`). An attacker child sharing `session_key` needs only one alert to escalate to `R3`.
- **Repro (`RT2_03`, `RT2_04`):** `gnome-shell` (`pid=1050`) + 1 child alert yields `L3 mesh.r3_cluster_swarm` in **both** Python and Rust. `pid=1` + 1 child alert yields `L3` in Rust vs `L1` in Python.
- **Fix:** Skip cluster projection whenever `obs.pid <= 1 || ent.esys_protected` in both engines.

### `RC-03` [`HIGH`] — `SessionCluster` Hot-Tier Eviction Flood
- **Location:** [cluster.rs:430-464](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/core/crates/hearth-fusion/src/mesh/cluster.rs#L430-L464), [hearth_mesh.py:1214-1219](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/src/monitoring/hearth_mesh.py#L1214-L1219)
- **Defect:** Hot-tier (`64`-slot) eviction picks solely by oldest `last_seen_ns`, ignoring whether a cluster has already escalated to `R3` or its `cluster_log_e`. Additionally, Rust promotes on `plane_count >= 2 || distinct_pids >= 2` while Python promotes on `c_planes >= 2 and c_tacs >= 2` (without expired-first victim preference).
- **Repro (`RT2_02_CLUSTER_HOT_FLOOD_EVICTION`):** Without flood, follow-up from `0xA102` returns `(3, 'mesh.r3_cluster_swarm', 3.7996)`. After flooding 70 weak (`e=2.5`) dummy 2-PID/2-plane sessions, **both** Python and Rust evict `0xA102` and return **`(0, 'mesh.none', 0.9123)`**.
- **Fix:** Rank hot-cluster victims by `(expired desc, escalated asc, cluster_log_e asc, last_seen_ns asc)` and align promotion criteria across Rust and Python.

### `RC-04` [`HIGH`] — `SessionCluster` Scoring Formula & Verdict Parity Break
- **Location:** [cluster.rs:323-328](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/core/crates/hearth-fusion/src/mesh/cluster.rs#L323-L328), [mod.rs:1784-1792](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs#L1784-L1792) vs [hearth_mesh.py:389-395,1635-1637](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/src/monitoring/hearth_mesh.py#L389-L395)
- **Defect:** Rust computes `cluster_log_e` as the sum of capped per-plane `log_e` and leaves `verdict.log_e_total` untouched. Python takes `max` per plane, runs `convex_mixture_log_e()`, and overwrites `verdict.log_e_total`, `active_planes`, and `tactic_count`.
- **Repro (`RT2_17`, `RT2_03`):** On identical 2-PID (`e=4.0`, `e=4.0`) input, Rust fires **`L3 mesh.r3_cluster_swarm`** while Python stays **`L1 mesh.r1_silent_cue`**. On `RT2_03`, `|Δlog_e| = 1.5169` (`2.9755` vs `1.4586`).
- **Fix:** Unify `SessionCluster::evaluate` on one exact Ville-valid formula and match `MeshVerdict` field semantics in both engines.

### `RC-05` [`HIGH`] — Rust `Shadow` Mode Cue Leak & Confused-Deputy EVSI Mismatch
- **Location:** [mod.rs:1437-1440](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs#L1437-L1440) vs [hearth_mesh.py:1402-1405](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/src/monitoring/hearth_mesh.py#L1402-L1405)
- **Defect:** Rust's confused-deputy cue branch does not check `!ent.esys_protected && !matches!(self.mode, MeshMode::Shadow)`, and runs through `try_emit_evsi` instead of `bypass_evsi`.
- **Repro (`RT2_41_SHADOW_MODE_HARD_CAP`):** In `Shadow` mode, Rust emits **`[cue.mem_inspect, cue.wall_egress_scrutiny]`** while Python emits **`[cue.mem_inspect]`**.
- **Fix:** Guard confused-deputy cues with `mode in {Adaptive, Strict} && !ent.esys_protected` and align `bypass_evsi` behavior.

### `RC-06` [`MED`] — Python Drops `c0_piggyback=True` Inside Coalesced 25 ms Bursts
- **Location:** [hearth_mesh.py:1322-1347](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/src/monitoring/hearth_mesh.py#L1322-L1347) vs [voi.rs:722-724](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/core/crates/hearth-fusion/src/mesh/voi.rs#L722-L724)
- **Defect:** When `coalesced=True`, Rust sets `tel.c0_piggyback = true` (`0.20x` shadow price discount). Python passes unmodified `self._telemetry`, suppressing valid follow-on cues in the same burst.
- **Repro (`RT2_19`, `RT2_13`):** On `RT2_19`, Python computes EVSI `-0.0758` (dropped `cue.deep_probe`) vs Rust `+1.19` (emitted). On `RT2_13`, Python drops `cue.probe_scan`.
- **Fix:** Construct a `PowerTelemetry` copy with `c0_piggyback=True` when `coalesced` is true in Python.

### `RC-07` [`MED`] — `OP-eFuse v2` Within-Plane Betting Drift & Rust Non-Monotonicity
- **Location:** [efuse.rs:789-815](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs#L789-L815) vs [hearth_mesh.py:241-279](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/src/monitoring/hearth_mesh.py#L241-L279)
- **Defect:** Rust iterates raw `cause_ring` slots without grouping by tactic, omits `.max(ev)` (so `2.0 -> 5.0` drops `m_e` to `2.64` before betting on step 3), omits the `TAU_SLOW_SECS` gap bound, and double-bets `A -> B -> A` oscillations.
- **Repro (`RT2_11`, `RT2_12`):** `Recon(2.0)->Impact(5.0)->Credential(2.0)` gives `1.5698` (Py) vs `1.4951` (Rs, `|Δ|=0.0747`). `A->B->A` gives `1.4555` (Py) vs `1.5995` (Rs, `|Δ|=0.1440`).
- **Fix:** Share one exact per-tactic grouping, `TAU_SLOW_SECS` window, and `m_e = max(m_e * inc, ev)` update rule.

### `RC-08` [`MED`] — Rust Checkpoint Accepts Weak 1-Byte HMAC Keys
- **Location:** [checkpoint.rs:248,387](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/core/crates/hearth-fusion/src/mesh/checkpoint.rs#L248) vs [hearth_mesh_bridge.py:1020,1039](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/src/monitoring/hearth_mesh_bridge.py#L1020)
- **Defect:** Rust checks only `key.is_empty()`, accepting `b"x"` on both export and import. Python enforces `len(key) >= 16`.
- **Repro (`RT2_40`):** `short_1byte_key_accepted: true` (Rust) vs `short_1byte_key_rejected: true` (Python).

### `RC-09` [`MED`] — `esys_protected` Lost Across Checkpoint Export/Import (Both Engines)
- **Location:** [checkpoint.rs:276-279,433-436](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/core/crates/hearth-fusion/src/mesh/checkpoint.rs#L276-L279), [hearth_mesh.py:1699-1702,1752-1755](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/src/monitoring/hearth_mesh.py#L1699-L1702)
- **Defect:** Neither wire format persists `esys_protected`.
- **Repro (`RT2_40`):** After importing a checkpoint containing verified `/usr/bin/gnome-shell` (`pid=1050`), a follow-up `Network` event escalates it to **`L3 mesh.r3_corroborated_stasis`** in **both** Rust and Python until `register_exec_role` runs again.

### `RC-10` [`MED`] — Python Checkpoint Schema & Hot-Cluster Capacity Gaps
- **Location:** [hearth_mesh_bridge.py:1067,1090](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/src/monitoring/hearth_mesh_bridge.py#L1067), [hearth_mesh.py:1766-1770](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/src/monitoring/hearth_mesh.py#L1766-L1770)
- **Defect:** `verify_and_decode_checkpoint` accepts `ev = -999.0` for `inodes` (no `[1.0, MAX_PLANE_E]` check) and `bool` for `entities.age_ns`. `import_checkpoint` writes unlatched clusters directly into `_clusters_hot`, bypassing `MAX_CLUSTER_HOT = 64` (grew to **`74`** in `RT2_40`).

### `RC-11` [`MED`] — Out-of-Range Sensor Temperatures Clamped to Thermal Panic
- **Location:** [voi.rs:95-104](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/core/crates/hearth-fusion/src/mesh/voi.rs#L95-L104), [hearth_mesh.py:525-531](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/src/monitoring/hearth_mesh.py#L525-L531)
- **Defect:** Both Rust `PowerTelemetry::sanitized()` and Python `set_power_telemetry()` clamp implausible wraparound readings (`cpu_temp_c=65261.85`, `nvme_temp_c=250.0`) to `125°C`/`150°C`/`100°C` instead of falling back to defaults (`45°C`/`38°C`), adding a spurious `+0.60` thermal surcharge (`lambda_eff` jumps `0.376 -> 0.976` on `RT2_23`, `0.35 -> 0.95` on `RT2_24` in Rust).

### `RC-12` [`MED`] — `EVSI-Cue v2` Formula, `MI`, Novelty & `gain` Drift
- **Location:** [voi.rs:149-231](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/core/crates/hearth-fusion/src/mesh/voi.rs#L149-L231) vs [hearth_mesh_rules.py:1091-1141](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/src/monitoring/hearth_mesh_rules.py#L1091-L1141), [hearth_mesh.py:1389,1436](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/src/monitoring/hearth_mesh.py#L1389)
- **Defect:** Four concrete drifts confirmed by `RT2_24`, `RT2_25`, and `RT2_37`:
  1. `cue_mi_factor`: `ImmunePreShadow` (`DefenseEvasion`) `1.45` (Py) vs `1.10` (Rs); `MemInspect` fallback `1.10` (Py) vs `1.15` (Rs); `DeepProbe` non-`Static` `1.55` (Py) vs `1.35` (Rs).
  2. `novelty`: Rust grants `deep_escalation` (`1.0`) for `DeepProbe` on `Static` with `ev < 5.0`; Python `compute_evsi_cue` returns `0.15` (`-1.4491` vs `-0.0725`), worked around inside `hearth_mesh.py:1437` by passing `active_planes=()` unconditionally.
  3. Python passes `gain = max(log_e, ln(e_value))` while Rust passes `log_e`, causing `RT2_37` to emit `cue.deep_probe` in Python (`real_nonce=1`) but not Rust (`real_seq=0`).
  4. On `NaN` `log_e`, Python returns `-1.0` sentinel while Rust computes `-4.3035`.

### `RC-13` [`MED`] — Python `set_mode("off")` Fails to Clear `SessionCluster` State
- **Location:** [hearth_mesh.py:541-543](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/src/monitoring/hearth_mesh.py#L541-L543) vs [mod.rs:774-776](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs#L774-L776)
- **Repro (`RT2_42_CLUSTER_CLEAR_ON_OFF`):** After `adaptive -> off -> adaptive`, a single follow-up child alert triggers **`L3 mesh.r3_cluster_swarm`** in Python (stale cluster retained) vs `L1 mesh.r1_silent_cue` in Rust (cleared).

### `RC-14` [`LOW`] — Operational & Hardening Observations
- **`TAINT_IO_URING` FP risk (`RT2_30`):** Any `Container`/`Build`/`Ide`/`Browser` event with `TAINT_IO_URING` permanently revokes benign discounting and forces `R2` + 2 cues even at `e=1.5` (`mod.rs:1700`, `hearth_mesh.py:1490`). Consider requiring `out_of_envelope` or a minimal `e_raw` floor.
- **Calibrator not wired into `ingest()`:** `RuleCalibrator` passes clamp & freeze tests (`RT2_15`, `RT2_16`) and is persisted in Python (not Rust), but `rule_multiplier()` is never applied during `ingest()` scoring.
- **Python stress latency (`RT2_44`):** Native Rust easily passes (`p50=3.21 µs`, `p99=5.22 µs <= 50 µs`); pure Python runs `p99=417.17 µs` under a 5,000-event storm (acceptable only if Rust remains the hot path).

---

## 4. Verification of Read-Only Invariant

`git status --short HearthAV/` returned **empty output** during harness execution (recorded as `"hearthav_git_status_empty": true` in [round1_results.json](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-self-98052a79/research/hearthmesh_v2/redteam/round1_results.json)).
