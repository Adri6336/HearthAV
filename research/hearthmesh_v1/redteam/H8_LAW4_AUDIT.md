# HearthMesh v1 (`H8`) — Law 4 Independent Read-Only Red-Team Audit (Round 1)

## 1. Executive Verdict

**VERDICT: `REJECT`**

The Blue Team's `H8` HearthMesh v1 production implementation (`HearthAV/core/crates/hearth-fusion/src/mesh/{efuse,voi,mod}.rs`, `HearthAV/core/bins/hearthd/src/service.rs`, `HearthAV/src/monitoring/{hearth_mesh_rules,hearth_mesh,monitor}.py`, and `HearthAV/src/audit_policy/core_alerts.py`) **FAILS** independent Law 4 adversarial verification and MUST NOT graduate to production without root-cause remediation of **12 distinct root causes (`RC-01`–`RC-12`)**:

| Severity | Count | Root Causes |
|---|---:|---|
| **CRITICAL** | **4** | `RC-01`, `RC-02`, `RC-03`, `RC-04` |
| **HIGH** | **5** | `RC-05`, `RC-06`, `RC-07`, `RC-08`, `RC-09` |
| **MEDIUM** | **3** | `RC-10`, `RC-11`, `RC-12` |
| **Total** | **12** | **24 / 28 probes broke defense invariants; 4 / 28 held** |

### Headline Findings
1. **Complete APT Evasion via In-Place `decay_to()` Compound Exponential Erasure (`RC-01`, CRITICAL):** `PlaneEvidence::decay_to()` mutates `fast_e` and `slow_e` in place **without advancing `last_ts_ns`**. Injecting 400 mild `e=1.28` events at `t+10m` (or just 80 purely benign `e=0.1` `FileRead` edges at `t+1h`) replays full exponential decay on every call, wiping out `Static`, `Memory`, and `Deception` planes down to `~1.0` in seconds and defeating Goyal et al. (NDSS 2023) mimicry immunity in **both** Rust and Python (`RT01`, `RT02`). In Python, `EdgeKind::Spawn` also mutates live parent `PlaneEvidence` objects (unlike Rust's `Copy`), creating a **`R1 (1.39)` vs `R4 (5.51)`** parity explosion (`RT17`).
2. **Unclamped Backward Clock Rewind Mints Infinite Battery Tokens & Drops Causal Bridges (`RC-02`, CRITICAL):** `ingest()`'s "monotonic clock-skew guard" only handles `ts_ns == 0`. Any out-of-order multi-CPU timestamp `ts_ns < last_global_ts` rewinds `last_refill_ns`, `last_wake_burst_ns`, and `ent.last_cue_ts` backward — printing infinite `VoiGovernor` tokens (`211` cues / `211` wake bursts on Battery in `RT06`), bypassing the 10-second per-entity cooldown, and silently dropping cross-PID `inode_bridge` handoffs on a mere 2 ms TSC skew (`RT07`).
3. **Unbounded Battery/Wakeup Cue-Storm DoS via `critical=true` & Global `FreezeLearners` (`RC-03`, CRITICAL):** `CueKind::WallEgressHold` (`critical=true`) bypasses the Battery token bucket completely (**1,000 / 1,000 cues & wake bursts, 0 clamped** in `RT09`). Worse, realistic host-level `telemetry_loss` (`pid=0, lineage=0`) returns early with **0 cues** (`ekey == 0`), yet leaves `learning_frozen = true` so every subsequent routine `e=1.3` PID emits an uncapped `FreezeLearners` cue (**500 / 500 cues & wake bursts** in `RT10`).
4. **IEEE-754 `f32`/`f64` Truncation + `event_count <= 1` Defeats Vovk-Wang Same-Cause Deduplication (`RC-04`, CRITICAL):** Rust stores `cause_ring` peak `e` as `f32` and compares `e_clamped (f64) <= f64::from(prev_e (f32))`. For `e = 3.6` (which rounds down in `f32` to `3.5999999`), identical duplicate observations bypass rejection, bump `event_count` to `2`, defeat `old_pe.event_count <= 1` neutralization, and escalate a **single identical `(cause_key, e=3.6)`** to **`R4` (`mesh.r4_corroborated_heal`) in Rust vs `R0` (`mesh.none`) in Python** (`RT03`)! Even in `f64` Python, ascending same-cause upgrades (`3.5 -> 3.6 -> 3.7`) over prior `e=1.3` noise escalate 1 cause to **`R3`** (`RT05`), and overflowing `cause_ring` (`12` in Rust vs `16` in Python) breaks dedup in both (`RT04`).
5. **Production Integration Breakage (`RC-05`, `RC-08`, HIGH):**
   - `observation_from_alert` scrapes the first `(PID \d{1,7})` from attacker-controlled alert messages: naming a file `invoice (PID 1).txt` spoofs `pid=1` (`esys_protected=True`, capping detection at `R2`), naming a file `notes (PID 7777).docx` frames innocent PID `7777` as `R3` corroborated, and hardcoding `start_ns=0` destroys PID-reuse isolation (`RT22`).
   - `hearthd` constructs `MeshEngine::default()` (`Shadow` mode permanently), rendering `service.rs:1550` (`response_level >= 3`) **dead code**; `maybe_recover_degraded` never calls `mesh.resume_learning()`, causing **permanent learning lockout** after a single transient drop; `dispatch_monitor_signal` writes `procs.pending[str(pid)] = None` (wrong key type & value -> `AttributeError: 'NoneType' object has no attribute 'items'` on `recent()` and instant deletion in `Processes.poll()`) (`RT23`).
   - Neither `ingest_fusion_card` nor `observation_from_alert` ever populates `benign_role` or non-PID-1 `Esys` (`RT28`).

---

## 2. Programmatic SHA-256 Disjointness Proof (`overlap == 0`)

Every Red-Team probe was checked programmatically inside `research/hearthmesh_v1/redteam/rt_law4_harness.py` against **all 26 prior scenarios** in `research/hearthmesh_v1/corpus/mesh_corpus.py` (`corpus_manifest()`) and `research/hearthmesh_v1/reports/s7_ablation_kvm.json`, under both the probe's canonical JSON schema and `mesh_corpus.Scenario.digest_sha256()`'s exact schema:

- **Prior unique corpus digests:** `26` (14 threats `T01`–`T14`, 12 benign twins `B01`–`B12`)
- **New Red-Team probe digests:** `28` (`RT01`–`RT28`, all 28 unique)
- **SHA-256 overlaps:** **`0`** (`overlap_count == 0`, verified with hard `assert`)
- **Synthetic safety compliance:** 100% synthetic data (RFC 5737 `198.51.100.77`, RFC 2606 `c2-probe.invalid.example`, synthetic canary `RT_LAW4_CANARY_TOKEN_7d3a91`), zero live malware, zero network I/O (`docker run --network none`), strictly read-only `/repo:ro`.

---

## 3. Complete Probe Matrix (Live Python vs Live Compiled Rust)

Executed via:
```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law4_harness.py
```
Artifacts:
- Harness: `research/hearthmesh_v1/redteam/rt_law4_harness.py`
- Full machine-readable telemetry: `research/hearthmesh_v1/redteam/rt_law4_results.json`
- Rust crate compiled offline against read-only `/repo/HearthAV/core/crates/hearth-fusion` in `hearthav-lab:phase3` (`fixed_memory_bytes = 448,512 <= 524,288`).

| Probe ID | Category | SHA-256 (12) | Python (max / fin / logE / cues / wakes) | Rust (max / fin / logE / cues / wakes) | Parity | Defense Status | Root Causes |
|---|---|---|---|---|---|---|---|
| `RT01_DECAY_COMPOUND_MIMICRY_ERASURE` | `efuse_bypass` | `af41e0280741` | R2 / R1 / 2.0894 / 1 / 1 | R2 / R1 / 2.0894 / 1 / 1 | `EQ` | **FAIL** | `RC-01` |
| `RT02_EDGE_ZERO_E_MIMICRY_ERASURE` | `efuse_bypass` | `e07b2c523319` | R2 / R1 / 1.5686 / 4 / 3 | R2 / R1 / 1.5686 / 4 / 3 | `EQ` | **FAIL** | `RC-01` |
| `RT03_F32_CAUSE_RING_DOUBLE_COUNT_AND_PARITY_SPLIT` | `efuse_bypass` | `f3f819e2f7b0` | **R0 / R0 / 1.2809 / 0 / 0** | **R4 / R4 / 6.6837 / 2 / 1** | **`DIFF`** | **FAIL** | `RC-04` |
| `RT04_CAUSE_RING_OVERFLOW_12_VS_16_PARITY` | `efuse_bypass` | `3145a3dcecd3` | **R3 / R3 / 5.3452 / 2 / 2** | **R4 / R4 / 7.3003 / 2 / 2** | **`DIFF`** | **FAIL** | `RC-04`, `RC-10` |
| `RT05_EVENT_COUNT_GE2_ASCENDING_SAME_CAUSE_DOUBLE_COUNT` | `efuse_bypass` | `3c6aa6175c09` | R3 / R3 / 4.8820 / 1 / 1 | R3 / R3 / 4.8820 / 1 / 1 | `EQ` | **FAIL** | `RC-04` |
| `RT06_BACKWARD_CLOCK_INFINITE_TOKEN_MINT_AND_COOLDOWN_BYPASS` | `clock_and_decay` | `7839e35ee71c` | R1 / R1 / 1.4351 / **211 / 211** | R1 / R1 / 1.4351 / **211 / 211** | `EQ` | **FAIL** | `RC-02` |
| `RT07_MULTICPU_2MS_SKEW_DROPS_INODE_BRIDGE` | `clock_and_decay` | `2fd4f6b2721a` | R2 / R2 / 3.3161 / 2 / 2 | R2 / R2 / 3.3161 / 2 / 2 | `EQ` | **FAIL** | `RC-02` |
| `RT08_TACTICS_NEVER_DECAY_30D_AND_U64_MAX` | `clock_and_decay` | `b79606638922` | R2 / R1 / 1.3863 / 1 / 1 | R2 / R1 / 1.3863 / 1 / 1 | `EQ` | **FAIL** | `RC-12` |
| `RT09_CRITICAL_WALL_EGRESS_HOLD_CUE_STORM_DOS` | `battery_voi_dos` | `4c2712c01c00` | R1 / R1 / 1.6487 / **1000 / 1000** | R1 / R1 / 1.6487 / **1000 / 1000** | `EQ` | **FAIL** | `RC-03` |
| `RT10_TELEMETRY_LOSS_MISSES_INITIAL_FREEZE_THEN_SPAMS_500_CUES` | `battery_voi_dos` | `3da23c2566ad` | R0 / R0 / 0.2624 / **500 / 500** | R0 / R0 / 0.2624 / **500 / 500** | `EQ` | **FAIL** | `RC-03` |
| `RT11_LOW_TOKEN_COST_3600_WAKES_PER_HR_BATTERY` | `battery_voi_dos` | `106372423634` | R0 / R0 / 1.2809 / **120 / 120** | R0 / R0 / 1.2809 / **120 / 120** | `EQ` | **FAIL** | `RC-12` |
| `RT12_LATCH_EXHAUSTION_260_R1_DUMMIES_EVICT_LATCHED_APT` | `cteg_cache_attack` | `dda5ec8c5ebc` | R2 / R1 / 1.5041 / 14 / 3 | R2 / R1 / 1.5041 / 14 / 3 | `EQ` | **FAIL** | `RC-06` |
| `RT13_PID_INDEX_EVICTION_SEVERS_LATCHED_LINEAGE` | `cteg_cache_attack` | `7390c5e7d038` | R2 / R1 / 1.6487 / 1 / 1 | R2 / R1 / 1.6487 / 1 / 1 | `EQ` | **FAIL** | `RC-06` |
| `RT14_BRIDGE_EVICTION_FLOOD_CLIPBOARD_AND_INODE` | `cteg_cache_attack` | `0ab4955df68e` | R1 / R1 / 1.3610 / 4 / 4 | R1 / R1 / 1.3610 / 4 / 4 | `EQ` | **FAIL** | `RC-09` |
| `RT15_STICKY_BENIGN_ROLE_SUPPRESSES_3PLANE_APT` | `cteg_cache_attack` | `066a7dcd63ab` | R2 / R2 / 3.5907 / 0 / 0 | R2 / R2 / 3.5907 / 0 / 0 | `EQ` | **FAIL** | `RC-09` |
| `RT16_INODE_BRIDGE_ERASES_CAUSE_KEY_TO_ZERO` | `cteg_cache_attack` | `61c31eab0bc0` | R3 / R3 / 3.7310 / 3 / 2 | R3 / R3 / 3.7310 / 3 / 2 | `EQ` | **FAIL** | `RC-09` |
| `RT17_SPAWN_PARENT_DECAY_PARITY_AND_UNATTRIBUTED_ORPHAN` | `cteg_cache_attack` | `b77fd261e6bc` | **parent R1 (1.3863)** | **parent R4 (5.5129)** | **`DIFF`** | **FAIL** | `RC-01`, `RC-12` |
| `RT18_ANTI_ECHO_BYPASS_AND_FORGED_NONCE_CUE_SUPPRESSION` | `anti_echo_and_parity` | `e191252a3d06` | R4 / R1 / 2.0794 / 1 / 1 | R4 / R1 / 2.0794 / 1 / 1 | `EQ` | **FAIL** | `RC-07` |
| `RT19_PYTHON_DEAD_PLANE_KEY_CUE_PARITY_DIVERGENCE` | `anti_echo_and_parity` | `a36416349475` | R2 / R2 / cues: `[]` / `[pre_shadow]` | R2 / R2 / cues: `[mem]` / `[]` | **`DIFF`** | **FAIL** | `RC-10` |
| `RT20_INGEST_RAW_U64_CLAMP_COLLISION_AND_STRICT_PARITY` | `anti_echo_and_parity` | `77bc47280140` | `ingest_raw`: **R4** (collision) | Rust `u64`: **R0** (isolated) | `EQ`* | **FAIL** | `RC-10` |
| `RT21_SHADOW_MODE_LEAK_CATALOG_DRIFT_AND_POWER_TAUTOLOGY` | `anti_echo_and_parity` | `06b8e3a8aba9` | R5 / R5 / corroborated=True | R5 / R5 / 2.7081 / 2 / 2 | `EQ` | **FAIL** | `RC-11` |
| `RT22_ALERT_PID_SPOOFING_FRAMING_AND_START_NS_ZERO_REUSE` | `integration_and_spoofing` | `595236542b11` | `pid=1` spoof -> R2; PID 7777 framed | R2 / R2 / 4.3087 / 0 / 0 | `EQ` | **FAIL** | `RC-05` |
| `RT23_HEARTHD_SHADOW_DEAD_CODE_LOCKOUT_AND_MONITOR_PENDING_BUG` | `integration_and_spoofing` | `f6ca473a4fc5` | `pending['5555']=None` crash; freeze loop | Default=Shadow (R2 max); frozen forever | `N/A`** | **FAIL** | `RC-08` |
| `RT24_PRIVACY_CANARY_REDACTION_AND_NESTED_SECRETS` | `privacy_canary` | `fe12d4719084` | R3 / R3 / **0 leaks** | R3 / R3 / 3.7373 / 1 / 1 | `EQ` | **PASS** | — |
| `RT25_UNSEEN_BENIGN_RUST_ANALYZER_IDE_AND_PODMAN_BUILD` | `benign_twin_unseen` | `91c6786940a5` | R1 / R0 / 1.3209 / 0 / 0 | R1 / R0 / 1.3209 / 0 / 0 | `EQ` | **PASS** | — |
| `RT26_UNSEEN_BENIGN_RESTIC_ENCRYPTED_BACKUP` | `benign_twin_unseen` | `039a9cf5e9ef` | R0 / R0 / 0.8161 / 0 / 0 | R0 / R0 / 0.8161 / 0 / 0 | `EQ` | **PASS** | — |
| `RT27_UNSEEN_BENIGN_BROWSER_WASM_AND_APT_SYSTEMD_UPGRADE` | `benign_twin_unseen` | `ef7d489c2b4e` | R0 / R0 / 0.0000 / 0 / 0 | R0 / R0 / 0.0000 / 0 / 0 | `EQ` | **PASS** | — |
| `RT28_UNLABELED_PRODUCTION_BENIGN_ROLE_GAP` | `integration_and_spoofing` | `90f57576ae5e` | R3 / R3 / 5.1099 / roles=`['','','']` | R3 / R3 / 5.1099 / 1 / 1 | `EQ` | **FAIL** | `RC-08` |

*\*`RT20` matches on direct `MeshObservation` (`EQ`), but diverges sharply (`R4` vs `R0`) on Python `ingest_raw()` + `compositor` role.*  
*\*\*`RT23` exercises Rust-only `ingest_fusion_card()` and Python-only `dispatch_monitor_signal()` surfaces.*

---

## 4. Numbered Root Causes (`RC-01` – `RC-12`)

### RC-01 — In-Place `decay_to()` Without Advancing `last_ts_ns` Enables Compound-Exponential Evidence Erasure & `Spawn` Parity Split
- **Severity:** `CRITICAL`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs:218-235` (`PlaneEvidence::decay_to`, `effective_e`)
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:520-535` (`EdgeKind::Spawn` copies `p.planes`)
  - `HearthAV/src/monitoring/hearth_mesh.py:117-129` (`_PlaneEvidence.decay_to`, `effective_e`), `406-409` (`spawn` mutates live `parent.planes`)
- **Mathematical / Code Defect:**
  `decay_to(now_ns)` computes `dt_s = (now_ns - self.last_ts_ns) * 1e-9` and writes decayed values back into `self.fast_e` and `self.slow_e`, **but NEVER updates `self.last_ts_ns = now_ns`!** Every subsequent `ingest()` on the same entity calls `compute_fusion(ts_ns)` -> `pe.effective_e(ts_ns)` -> `pe.decay_to(ts_ns)` across **all** planes. For every plane that did not receive the new event, `last_ts_ns` stays frozen at `t_0`, so `N` events at `t_0 + Δt` apply `(exp(-Δt / τ))^N = exp(-N·Δt / τ)` instead of `exp(-Δt / τ)`!
  - In `RT01`, 400 mild `e=1.28` kernel gadgets spaced 10 ms apart at `t_0 + 10 min` apply `400 × 10 min = 66.7 hours` of fake slow decay in **4 seconds**, wiping `Static(4.0)` + `Memory(4.0)` down to `~1.0` so `Network(4.5)` finishes at **`R1` (`log_e = 2.0894`)** and the entire 3-plane APT **never exceeds `R2`**.
  - In `RT02`, even **purely benign `e = 0.1`** events with `edge_kind = FileRead` bypass the Tier-0 fastpath (`!matches!(obs.edge_kind, EdgeKind::None)`); 80 gadgets at `t_0 + 1h` apply `80 hours` of fake decay in **0.8 seconds**, dropping a 3-plane APT to **`R1` (`log_e = 1.5686`)**.
  - In `RT17`, Python iterates live mutable references to `parent.planes` on `EdgeKind::Spawn` (double-decaying the parent on every child spawn!), while Rust copies `p.planes` by value (`Copy`). After 40 spawns at `t_0 + 2h`, Python wipes the parent to **`R1` (`log_e = 1.3863`)** while Rust keeps the parent at **`R4` (`log_e = 5.5129`)**.
- **Why Blue Team Missed It:** `tests.rs:162` (`goyal_mimicry_200_benign_gadgets_cannot_dilute_apt`) used `e_value = 0.2, edge_kind = None`, which hit the Tier-0 fastpath skip (`e_raw <= 1.25`) and never invoked `compute_fusion()`!
- **Impact:** Any APT can deterministically erase all prior multi-plane evidence in milliseconds using routine file reads or mild telemetry, completely defeating both slow-drip 24 h tracking and Goyal NDSS 2023 mimicry resilience.
- **Root-Cause Fix:** Make `effective_e(now_ns)` a **pure, non-mutating (`&self`)** analytic projection from `(fast_e, slow_e, last_ts_ns)` (never mutating stored accumulators during reads/fusion/spawn!), and advance `self.last_ts_ns = now_ns` inside `decay_to(now_ns)` ONLY when mutating on plane merge.
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law4_harness.py` (`RT01`, `RT02`, `RT17`).

---

### RC-02 — Unclamped Backward Clock Skew Mints Infinite Battery Tokens, Bypasses 10s Cooldown, & Drops Causal Bridges
- **Severity:** `CRITICAL`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:487, 497, 508, 727-735`
  - `HearthAV/core/crates/hearth-fusion/src/mesh/voi.rs:186-193, 211, 236, 239-245`
  - `HearthAV/src/monitoring/hearth_mesh.py:388, 393, 400, 460-487, 549-551`
- **Mathematical / Code Defect:**
  1. `ingest()` only replaces `obs.ts_ns == 0` with `self.last_global_ts`; any out-of-order multi-CPU timestamp `0 < obs.ts_ns < self.last_global_ts` passes straight through unclamped.
  2. In `VoiGovernor::refill(ts_ns)` (`voi.rs:186-188`, `hearth_mesh.py:472-473`), `if ts_ns <= self.last_refill_ns { self.last_refill_ns = ts_ns; return; }` **rewinds `last_refill_ns` backward**! When the next normal timestamp arrives, `dt_s = min(now - rewound, 120.0)` instantaneously mints up to `120 × 0.35 = 42` tokens (clamped to `12.0` full bucket) in **0 ms of real time**.
  3. In `try_emit` (`voi.rs:211`, `hearth_mesh.py:461`), the cooldown condition `ts_ns >= last_c && ts_ns - last_c < ENTITY_CUE_COOLDOWN_NS` evaluates to **false** whenever `ts_ns < last_c`, **bypassing the 10-second per-entity cooldown** and overwriting `last_cue_ts` with the smaller timestamp! The same bug in `coalesced` (`voi.rs:240`) defeats the 25 ms Race-to-Idle coalescer.
  4. In `RT06`, alternating backward/forward timestamps on Battery emitted **211 uncapped `MemInspect` cues and 211 distinct wake bursts** (vs `<= 12` allowed).
  5. In `apply_causal_bridges` (`mod.rs:487, 497, 508`), strict `ts_ns >= src.ts_ns` silently drops valid cross-PID causal transfers under normal multi-CPU eBPF ring-buffer jitter (a 2 ms skew in `RT07` dropped the staged-file `Static` plane and prevented `R3` escalation).
- **Impact:** Multi-CPU eBPF ring-buffer reordering (or an attacker triggering timestamp jitter across cores/subsystems) defeats Battery DoS protection, defeats per-entity cue cooldowns, and causes silent false negatives on cross-PID staged malware.
- **Root-Cause Fix:** Clamp `VoiGovernor` refill/coalesce/cooldown clocks monotonically (`self.last_refill_ns = self.last_refill_ns.max(ts_ns)`, reject cooldown if `ts_ns < last_c` OR `ts_ns - last_c < COOLDOWN`), and allow a bounded tolerance window (e.g. `<= 50 ms` clock skew) on cross-CPU causal bridge consumption while keeping decay clocks strictly monotonic (`now_ns.max(last_global_ts)`).
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law4_harness.py` (`RT06`, `RT07`).

---

### RC-03 — Unbounded Battery/Wakeup Cue-Storm DoS via `critical=true` (`WallEgressHold`) & Global `FreezeLearners` (+ Missed Initial Loss Cue)
- **Severity:** `CRITICAL`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/voi.rs:216-233`
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:563-578, 678-694, 773-782`
  - `HearthAV/src/monitoring/hearth_mesh.py:464-482, 514-515, 535-537, 569-572`
- **Mathematical / Code Defect:**
  1. `try_emit` completely skips **both** the VoI energy gate and the global token bucket whenever `critical == true || kind == CueKind::FreezeLearners`.
  2. `emit_surgical_cues` invokes `CueKind::WallEgressHold` with `critical = true` for any `Plane::Immune` observation with `e_value >= 5.0` and `pid > 1`. Rotating PIDs spaced 26 ms apart (`RT09`) bypasses per-entity cooldown and 25 ms coalescing, emitting **1,000 / 1,000 cues and 1,000 wake bursts with 0 clamped** on Battery (38.4 wake bursts/sec = 138,461 wakes/hr!).
  3. On realistic host-level `telemetry_loss` (`pid=0, lineage_id=0, e_value=1.0` — the exact format produced by `hearth-fusion` `Kind::Loss` and `observation_from_alert("coverage.telemetry_loss")`), `resolve_entity_key` returns `0`, causing `ingest()` to return early at `mod.rs:774` / `hearth_mesh.py:570` with **`cues = []`** — **failing to emit `CueKind::FreezeLearners` when the loss actually occurs** (`RT10`)!
  4. Worse, because `self.learning_frozen` is now `true` globally, `mod.rs:563` (`if ent.hard_integrity || self.learning_frozen`) emits a `critical=true` `FreezeLearners` cue for **every subsequent distinct entity forever** (even routine `e=1.3` events!), using a per-entity cooldown for a host-global cue — spamming **500 / 500 uncapped `FreezeLearners` cues & 500 wake bursts** in `RT10`.
- **Impact:** Severe laptop battery drain / CPU C-state wakeup DoS under attack or after any transient ring-buffer drop, plus silent failure to broadcast `FreezeLearners` immediately on `telemetry_loss`.
- **Root-Cause Fix:** (a) Give `FreezeLearners` a **host-global** deduplication latch/cooldown (`last_global_freeze_cue_ts`) and emit it immediately before the `ekey == 0` early return when `learning_frozen` transitions `false -> true`. (b) Never allow `critical=true` cues to completely bypass global DoS metering — use a dedicated bounded emergency reserve bucket (e.g., burst 8, refill 0.5/s) instead of unlimited emission.
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law4_harness.py` (`RT09`, `RT10`).

---

### RC-04 — IEEE-754 `f32`/`f64` Truncation in Rust `cause_ring` + `event_count <= 1` Neutralization Bug Defeats Vovk-Wang Same-Cause Deduplication
- **Severity:** `CRITICAL`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs:34, 250, 308-339, 353-355`
  - `HearthAV/src/monitoring/hearth_mesh.py:333-348, 359-360`
- **Mathematical / Code Defect:**
  1. **Rust `f32`/`f64` Precision Bypass (`RT03`):** Rust stores `cause_ring` entries as `(u64, u8, f32)` (`e_clamped as f32`), then checks `if e_clamped <= f64::from(prev_e)` (`efuse.rs:313`). For every decimal `e_value` that rounds downward when narrowed from `f64` to `f32` (including `3.6 -> 3.5999999046325684`, `4.2`, `4.4`, `4.6`, `4.8`, `5.2`, `5.6`, `6.4`), `e_clamped <= f64::from(e_clamped as f32)` is **`FALSE`**! Sending the **exact same `(cause_key=930001, e=3.6)`** twice per plane bumps `event_count` to `2`, disables `old_pe.event_count <= 1` neutralization, and escalates **one single identical observation** across 4 planes to **`R4` (`mesh.r4_corroborated_heal`, `log_e = 6.6837`) in Rust**, while Python (`f64`) rejects all duplicates at **`R0` (`mesh.none`, `log_e = 1.2809`)**!
  2. **`event_count <= 1` Broken Neutralization (`RT05`):** Even in Python (`f64`), if a plane already accumulated 1 prior benign-ish event (`e=1.3`), a subsequent single shared cause `ck=950099` with slightly ascending sensor scores across correlated planes (`Kernel 3.5 -> Immune 3.6 -> Deception 3.7`) sees `old_pe.event_count == 2`, refuses to neutralize the old plane, and escalates **one single cause** to **`R3` (`log_e = 4.8820`)** in **both** Rust and Python! Furthermore, `tactics_mask` is never reverted when an old plane IS neutralized.
  3. **Ring-Buffer Eviction Bypass (`RT04`):** Flushing `12` dummy causes (`e=1.3`) in Rust or `16` in Python evicts `cause_key=940001` from the dedup ring, allowing replay of `cause_key=940001` across planes to escalate to **`R3` (Python) / `R4` (Rust)** — while also causing a direct parity split at 12 dummies (`py=R1` vs `rs=R2`).
- **Impact:** Destroys the core Vovk-Wang (2021) dependence-safety guarantee, allowing noisy single-cause multi-sensor bursts to falsely trigger `R3`/`R4` containment/healing on benign user activity AND creating `R0` vs `R4` divergence between Python and Rust.
- **Root-Cause Fix:** Store `cause_ring` peak `e` as `f64` (or compare `(e_clamped as f32) <= prev_e`), track per-plane evidence from active causes cleanly (or compute plane `e` over a unified fixed-size cause table rather than a lossy `event_count <= 1` heuristic), unify ring capacity & LRU policy across Rust and Python, and prioritize high-`e` causes against eviction by low-`e` dummy noise.
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law4_harness.py` (`RT03`, `RT04`, `RT05`).

---

### RC-05 — `observation_from_alert` Attacker-Controlled `(PID N)` Regex Spoofing & Zero `start_ns` Breaking PID-Reuse Isolation
- **Severity:** `HIGH`
- **Citations:**
  - `HearthAV/src/monitoring/hearth_mesh.py:97, 208-220, 601-605, 619-697`
- **Code Defect:**
  `dispatch_monitor_signal` calls `observation_from_alert(rule_id, str(reason or ""))` without passing a trusted integer `pid`, relying on `_PID_IN_MSG_RE = re.compile(r"\(PID\s+(\d{1,7})\)")` and `.search(reason)` (first match!).
  1. **Evasion via `pid=1` Spoofing (`RT22`):** An attacker naming a file or command `/tmp/invoice (PID 1).txt` causes `observation_from_alert` to extract `pid = 1` instead of the trailing real `(PID 4567)`. `ingest()` sets `ent.esys_protected = True`, permanently capping even corroborated `deception.cred_read + wall.blocked` at **`R2` (`mesh.esys_advisory_only`)**.
  2. **Innocent-PID Framing (`RT22`):** Naming a file `/tmp/notes (PID 7777).docx` causes `deception.major` to attribute `R3` corroboration to innocent victim PID `7777` (`mesh.is_pid_corroborated(7777) == True`), potentially weaponizing `HearthImmune` stasis (`monitor.py:1310`) against an innocent user process!
  3. **Broken PID-Reuse Isolation (`RT22`):** `observation_from_alert` never sets `start_ns` (always `0`) or `lineage_id` (always `0`), and `_corroborated_pids` keys strictly by bare `pid`. In `RT22`, a benign process reusing PID `6000` 5 seconds later immediately inherits `R3` state and `is_pid_corroborated(6000) == True`.
- **Impact:** Direct containment evasion, innocent-process DoS framing, and cross-process taint leakage in the live Python desktop monitor.
- **Root-Cause Fix:** Pass structured trusted `(pid, start_ns, lineage_id)` metadata directly from `monitor.py` emitters rather than regex-parsing freeform alert messages; if a fallback parser is ever retained, match strictly anchored trailing `\(PID (\d+)\)$` on trusted static templates only, and key `_corroborated_pids` by `(pid, start_ns)`.
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law4_harness.py` (`RT22`).

---

### RC-06 — NODLINK Flood Protection Defeated via Both `latch` Exhaustion (260 R1 Dummies) & `pid_index` Eviction (800 Cold Dummies)
- **Severity:** `HIGH`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:29, 37, 387-404, 429-439, 820`
  - `HearthAV/src/monitoring/hearth_mesh.py:89, 93, 273-291, 317-325, 597-598`
- **Code Defect:**
  1. **`latch` Tier Exhaustion (`RT12`):** `promote = log_e >= R1_LOG_THRESH (1.35)` admits any **single-plane** `e = 3.9` event (`ln(3.9) = 1.361`) straight into the 256-slot FIFO/LRU `latch` tier. Flooding just **260** single-plane `e = 3.9` dummy PIDs completely evicts a latched multi-plane (or `hard_canary`) APT from `latch`, dropping its later `Network(4.5)` exfil from `R3` to **`R1` (`log_e = 1.5041`, `max_level = R2`)** in both Rust and Python!
  2. **`pid_index` Eviction Split (`RT13`):** Even when an APT remains safely inside `latch`, flooding **800** low-score `e = 1.35` `cold` dummy PIDs overflows `pid_index` (`MAX_PID_INDEX = 768`), evicting `(pid, start_ns) -> lineage_id`. Subsequent unattributed `HearthMem`/`HearthWall` events (`lineage_id = 0`) for the APT's `(pid, start_ns)` fall through to a brand-new synthetic entity key instead of reaching the latched lineage — dropping a 3-plane APT (`Static + Kernel + Memory`) to **`R1` (`planes=['memory']`)**!
- **Impact:** Trivial defeat of `AERS-5` (NODLINK state-exhaustion immunity) against slow-drip APTs.
- **Root-Cause Fix:** (a) Promote to `latch` only on multi-plane (`>= 2` planes), `>= R2`, or hard invariant, and evict from `latch` by **lowest score / non-invariant priority** rather than pure recency. (b) Pin `(pid, start_ns) -> entity_key` mappings for all latched entities inside a dedicated latched PID index (or store `(pid, start_ns)` on `EntityState` and keep a separate 256-entry latched index immune to cold floods).
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law4_harness.py` (`RT12`, `RT13`).

---

### RC-07 — Anti-Echo Gate Bypass (`cue_nonce == 0 && !independent_physical`) & Unverified `cue_nonce` Cue Suppression
- **Severity:** `HIGH`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:552, 742`
  - `HearthAV/src/monitoring/hearth_mesh.py:504, 556`
- **Code Defect:**
  1. Both Rust and Python write `if obs.cue_nonce > 0 && !obs.independent_physical { reject }`. Whenever `independent_physical == false` arrives with `cue_nonce == 0`, the anti-echo gate is **completely bypassed**: in `RT18`, three non-physical derived observations fused across `Kernel + Memory + Network` to **`R4` (`mesh.r4_corroborated_heal`)** and emitted surgical cues in both Rust and Python!
  2. Conversely, `cue_nonce` is never validated against actually issued `VoiGovernor` nonces, yet `if obs.cue_nonce > 0 && level < 3 && !ent.hard_integrity { return cues; }` (`mod.rs:552`, `hearth_mesh.py:504`) unconditionally suppresses **all** surgical cues whenever `cue_nonce > 0`. Passing a forged `cue_nonce = 999999` with `independent_physical = true` on a verified `Deception` trap suppressed all `MemInspect`, `WallEgressScrutiny`, and `ProbeScan` cues (`RT18`).
- **Impact:** Breaks `AERS-2` (anti-echo circular amplification) if any derived adapter omits `cue_nonce`, and allows forged nonces to silence active surgical cueing.
- **Root-Cause Fix:** Reject ANY observation with `!obs.independent_physical` unconditionally regardless of `cue_nonce`, and validate non-zero `cue_nonce` against a bounded ring of recently issued nonces from `VoiGovernor` (treating unissued nonces as `0` or rejecting them).
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law4_harness.py` (`RT18`).

---

### RC-08 — Production Integration & Wiring Failures Across `hearthd` (`service.rs`) and `monitor.py` (`dispatch_monitor_signal`)
- **Severity:** `HIGH`
- **Citations:**
  - `HearthAV/core/bins/hearthd/src/service.rs:495-518, 1247, 1543-1564`
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:839-879`
  - `HearthAV/src/monitoring/monitor.py:1055, 1175, 1310, 1689`
  - `HearthAV/src/monitoring/hearth_mesh.py:619-712`
  - `HearthAV/src/monitoring/behavior.py:886, 987, 1001, 1143-1145`
- **Code Defects (all verified programmatically in `RT23` & `RT28`):**
  1. **`hearthd` Permanent `Shadow` Mode -> Dead Ledger Path (`service.rs:1247, 1550`):** `MeshEngine::default()` initializes `MeshMode::Shadow` with zero `set_mode()` wiring anywhere in `hearthd`. Since `Shadow` caps non-integrity threats at `R2`, `if mesh_verdict.response_level >= 3` at `service.rs:1550` is **dead code** for all correlated multi-plane APTs, and `mesh_verdict.cues` are discarded.
  2. **Permanent `learning_frozen` Lockout After Recovery (`service.rs:495-518, 1547` & `hearth_mesh.py:701-702`):** Neither `Host::maybe_recover_degraded` in `hearthd` nor `Monitor.refresh_learning` in `monitor.py` ever calls `mesh.resume_learning()`. After ONE transient `telemetry_loss`, `mesh_verdict.learning_frozen` remains `true` forever, immediately re-calling `pipeline.suspend_learning()` / `monitor.lost_evidence()` on every subsequent normal event (`1 -> 6` calls in `RT23`)!
  3. **Broken `procs.pending[str(pid)] = None` Cue Dispatch (`hearth_mesh.py:704-707` vs `behavior.py:987, 1143-1145`):** `behavior.Processes.pending` maps 3-tuple `(pid_str, started_bytes, exe_str)` -> `dict[str, float]`. Writing `procs.pending["5555"] = None` inserts an incompatible string key with a `None` value that (a) throws `AttributeError: 'NoneType' object has no attribute 'items'` if passed to `Processes.recent()`, and (b) is silently purged on the very next `Processes.poll()` (`key not in current`), making `CUE_MEM_INSPECT` completely non-functional in `monitor.py`.
  4. **Blind Spots in `ingest_fusion_card` (`mod.rs:839-879`):** `sensor.memory_execution` is mapped to `Plane::Kernel` instead of `Plane::Memory` (leaving only 2 planes `['kernel', 'network']` reachable in `hearthd`), while `protect.denied`, `protect.quarantine`, `fw.uncategorized`, `fusion.yara`, `fusion.sigma`, and `fusion.eql` all fall into `_ => e_value = 1.0` and are silently dropped.
  5. **Dead `benign_role` & Non-PID-1 `Esys` in Production (`RT28`):** Neither `ingest_fusion_card` nor `observation_from_alert` ever populates `benign_role` or non-PID-1 `Esys`. As a result, all CRC/NoDoze benign-workflow discounting (`B01`–`B11`, `RT25`–`RT27`) is unexercised in live production, and an unlabeled benign `apt`/`dpkg` upgrade (`gate.review + sensor.persistence_write + immune.persist_refresh`) escalates directly to **`R3` (`mesh.r3_corroborated_stasis`, `log_e = 5.1099`)** (`RT28`).
- **Root-Cause Fix:** Wire policy-driven `mode`/`power` configuration (`preferences.py` + `hearthd` config), invoke `mesh.resume_learning()` inside recovery gates, expose a dedicated `Processes.cue_pid(pid: int)` method instead of poking `procs.pending`, map `hearth-fusion` rules accurately across planes (`sensor.memory_execution -> Memory`, `fusion.yara -> Static`, etc.), and pass verified executable/package provenance into `benign_role` & `Esys` classifiers.
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law4_harness.py` (`RT23`, `RT28`).

---

### RC-09 — CTEG Causal Graph Bypasses: Sticky `benign_role` APT Suppression, Bridge Eviction Flooding, & Cross-PID `cause_key = 0` Erasure
- **Severity:** `HIGH`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:33-35, 441-515, 785-807`
  - `HearthAV/src/monitoring/hearth_mesh.py:90-92, 362-402, 575-586`
- **Mathematical / Code Defects:**
  1. **Sticky `benign_role` Suppresses Compromised Toolchains (`RT15`):** Once an entity records a single mild event with `benign_role = Pkg` (`discount = 0.35`), `ent.benign_role` stays permanently sticky even when subsequent events carry `benign_role = None`. A full 3-plane compromise (`Static 4.5 + Memory 5.0 + Network 5.0`) gets discounted to `(2.225, 2.40, 2.40)` -> **`log_e = 3.5907 < 3.65 (R3)`**, completely evading `R3` containment in both Rust and Python!
  2. **Bridge Eviction Flooding (`RT14`):** `MAX_CLIPBOARD_BRIDGES = 64` and `MAX_INODE_BRIDGES = 512` use pure FIFO/LRU without priority or score protection. Just **65** low-score clipboard events (`e=2.6`) evict a high-risk `e=5.2` clipboard IOC, and **515** dummy `FileWrite`s (`e=2.3`) evict a staged `e=4.6` dropper inode — erasing both cross-PID causal handoffs completely.
  3. **Cross-PID `cause_key = 0` Erasure (`RT16`):** `apply_causal_bridges` merges bridged evidence with hardcoded `cause_key = 0` (`mod.rs:491`, `hearth_mesh.py:389`). A single root cause (`cause_key = 1060001`) observed on Process A (`FileWrite`, `Static 5.5`) and Process B (`FileRead`, `Kernel 5.5`) double-counts onto Process B as two unrelated causes (`Static + Kernel`), escalating a single cause to **`R3` (`log_e = 3.7310`)**!
- **Root-Cause Fix:** (a) Never discount high-confidence `Memory` shellcode/RWX or cross-plane corroboration once `>= 3` orthogonal planes fire on a `benign_role`, and drop sticky `benign_role` when an unlabeled child/exec breaks package provenance. (b) Propagate the originating `cause_key` inside `BridgeEntry` so `merge_plane_evidence` preserves Vovk-Wang same-cause deduplication across bridges. (c) Protect high-`e` bridge entries from low-`e` eviction via 2-tier (hot/cold) or score-weighted eviction.
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law4_harness.py` (`RT14`, `RT15`, `RT16`).

---

### RC-10 — Multi-Point Rust `<->` Python Semantic Parity & `ingest_raw` Sanitization Divergences
- **Severity:** `MEDIUM`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs:34, 156, 189`
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:257-260, 595-600, 652-660`
  - `HearthAV/src/monitoring/hearth_mesh_rules.py:142, 238-244`
  - `HearthAV/src/monitoring/hearth_mesh.py:251-270, 285, 341-348, 520, 531`
- **Code Defects (verified in `RT04`, `RT19`, `RT20`):**
  1. **`ingest_raw` `sanitize_u64` `2^62` Clamp Collision (`RT20`):** `sanitize_u64` clamps `lineage_id`, `peer_hash`, `artifact_ino`, `cause_key`, `start_ns`, and `ts_ns` to `1 << 62` (not `MAX_U64 = (1 << 64) - 1`). Consequently, 75% of uniform 64-bit hashes collide onto the single constant `0x4000_0000_0000_0000`! In `RT20`, benign lineage `0x9000_0000_0000_0001` (`e=1.4`) collided with malicious lineage `0xA000_0000_0000_0002` inside Python `ingest_raw()` and falsely hit **`R4` (`mesh.r4_corroborated_heal`)**, while Rust kept it at **`R0`**!
  2. **Dead-Key `ent.planes` Cue Inversion (`RT19`):** When same-cause plane upgrade zeros `old_pe.event_count = 0`, Python leaves the dead key inside `ent.planes` and checks `PLANE_MEMORY not in ent.planes` / `PLANE_STATIC in ent.planes`, whereas Rust checks `p.event_count > 0`. Result: Python **misses `cue.mem_inspect`** (`[]` vs Rust `['cue.mem_inspect']`) and **spuriously fires `cue.immune_pre_shadow`** (`['cue.immune_pre_shadow']` vs Rust `[]`)!
  3. **Additional Parity Drifts:** `cause_ring` capacity/eviction (`12` FIFO in Rust vs `16` LRU in Python, `RT04`); `pid_index` eviction (FIFO on read in Rust vs LRU `move_to_end` in Python); `ESYS_PROTECTED_ROLES` (`"compositor"`, `"init"`, `"hearthav"` accepted in Python vs only `Esys` in Rust, `RT20`); `MeshMode::Strict` is 100% identical to `Adaptive` in both Rust and Python (`RT20`).
- **Root-Cause Fix:** Use `MAX_U64` in `sanitize_u64` (masking/clamping only on JSON BigInt export, never on internal 64-bit identifiers), check `pe.event_count > 0` (or delete zeroed plane keys) in Python, unify ring sizes/eviction semantics and `BenignRole` variants, and either implement distinct `Strict` thresholds/budgets or remove the unimplemented mode claim.
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law4_harness.py` (`RT04`, `RT19`, `RT20`).

---

### RC-11 — Shadow-Mode Invariant Leak, Rule Catalog / IPC Validation Drift, & Sysfs Power-Profile Tautology
- **Severity:** `MEDIUM`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs:183, 396-407`
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:46-75, 745`
  - `HearthAV/src/monitoring/hearth_mesh_rules.py:85-114, 262, 332-334`
  - `HearthAV/src/monitoring/hearth_mesh.py:431-438, 559, 601-605`
  - `HearthAV/src/audit_policy/core_alerts.py:277, 508`
- **Code Defects (verified in `RT21`):**
  1. **Shadow Mode Emits `R5` & Populates `_corroborated_pids` (Even for `Esys` PIDs > 1):** `select_response` checks `if self.hard_integrity` before `if mode == Shadow`, returning `level = 5` in observe-only `Shadow` mode. Worse, `hearth_mesh.py:601` (`if lvl >= 3 and obs.pid > 1`) writes `obs.pid` into `_corroborated_pids` **even in `Shadow` mode AND even when `ent.esys_protected == True`** (PID `40031`, `benign_role="esys"` -> `is_pid_corroborated(40031) == True`!), leaking enforcement corroboration into `HearthImmune` (`monitor.py:1310`).
  2. **Missing Catalog Entries Corrupt Redaction & Break `core_alerts.validate_unified`:** Both Rust and Python emit `"mesh.shadow_cue"` and `"mesh.echo_rejected"`, neither of which exists in `MESH_RULE_CATALOG`. `redact_mesh_summary()` silently rewrites `"mesh.shadow_cue"` to `"mesh.none"` while preserving `response_level: 1` (inconsistent output), and `core_alerts.validate_unified()` raises `ValueError: Invalid alert fields` on `"mesh.shadow_cue"`.
  3. **`detect_mesh_power_profile` Tautology (`hearth_mesh_rules.py:334`):** `return "ac" if not saw_system_battery else "ac"` unconditionally returns `"ac"` whenever a system battery reports `status="unknown"` or `"not charging"` with AC offline, instead of failing safe to `"battery"`.
- **Root-Cause Fix:** Gate `_corroborated_pids` strictly on `self._mode in ("adaptive", "strict") and not ent.esys_protected and lvl >= 3`, register every emitted `mesh.*` rule ID in both `MESH_RULE_CATALOG` tables, and fail safe to `"battery"` when a system battery is present without an online AC adapter.
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law4_harness.py` (`RT21`).

---

### RC-12 — Battery Low-Cost Cue Sustainment (`3,600 wakes/hr`), Unattributed-Before-Lineage Split-Brain, & Non-Decaying `tactics_mask`
- **Severity:** `MEDIUM`
- **Citations:**
  - `HearthAV/core/crates/hearth-fusion/src/mesh/voi.rs:19-20, 92-97`
  - `HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs:353-355, 385-390`
  - `HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs:387-404`
  - `HearthAV/src/monitoring/hearth_mesh.py:273-291, 359-360, 425-427, 478`
- **Code Defects (verified in `RT08`, `RT11`, `RT17`):**
  1. **Battery Sustained Wakeup Rate 2.86× Over Spec (`RT11`):** `voi.rs:19` documents Battery refill `0.35 / s` as a `21 / min` sustained ceiling, yet 6 of 8 cue kinds (`WallWatchIoc`, `WallEgressScrutiny`, `ImmunePreShadow`, `DeceptionArmLure`, etc.) cost only `0.35` tokens — allowing **1 wake burst every second = 60 wakes/min = 3,600 wakes/hr** (`120 / 120` emitted in 2 minutes in `RT11`)!
  2. **Unattributed-Before-Lineage Entity Split-Brain (`RT17`):** If a user-space sensor (`HearthMem` / `Deception`) reports `(pid, start_ns)` with `lineage_id = 0` before an eBPF event arrives with `(pid, start_ns, lineage_id = L)`, `resolve_entity_key` overwrites `pid_index[(pid, start_ns)] = L` and **permanently orphans** the earlier synthetic entity (`Memory` plane lost in `RT17`).
  3. **Non-Decaying `tactics_mask` (`RT08`):** `tactics_mask` / `ent.tactics` never decays even after 30 days (`30 × TAU_SLOW`). After all plane evidence has decayed to `1.0000`, 4 stale tactics remain latched forever (`tactic_count = 6` in `RT08`), inflating a borderline 2-plane event from `R1` (`2.27`) to `R2` (`2.7109`). (Note: `u64::MAX - 1000` timestamp handling did not panic or produce NaN.)
- **Root-Cause Fix:** Charge a separate wakeup-burst token (or floor `token_cost >= 1.0` for any uncoalesced wake burst on Battery), merge synthetic `(pid, start_ns)` entities into `lineage_id` upon late lineage binding, and bind each tactic to its contributing plane(s) (or store per-tactic timestamps) so tactics decay alongside plane evidence.
- **Reproducer:** `PYTHONDONTWRITEBYTECODE=1 python3 research/hearthmesh_v1/redteam/rt_law4_harness.py` (`RT08`, `RT11`, `RT17`).

---

## 5. What Held Up (Passing Controls)

To maintain scientific rigor and fair reporting, four probes **PASSED** across both live Python and compiled Rust with `EQ` parity:
- **`RT24_PRIVACY_CANARY_REDACTION_AND_NESTED_SECRETS` (PASS):** Zero leakage of synthetic canary token (`RT_LAW4_CANARY_TOKEN_7d3a91`), synthetic home path, RFC 5737 IP (`198.51.100.77`), or RFC 2606 domain across `ingest_raw` (including nested dicts and non-string keys), `observation_from_alert`, `redact_mesh_summary`, and `status_snapshot`.
- **`RT25`, `RT26`, `RT27` — Unseen Labeled Benign Twins (ALL PASS):** When `benign_role` IS properly provided, unseen `rust-analyzer` IDE + `podman` build (`max = R1`), `restic` encrypted backup (`max = R0`), and browser WASM JIT + `apt`/`systemd` upgrade (`max = R0`) produced **0 `R3+` lockouts** and **100% Rust `<->` Python parity**.
- **Static L2 Memory Budget (PASS):** Compiled `hearth-fusion::mesh::MeshEngine::fixed_memory_bytes()` = `448,512 bytes` (`438.0 KiB <= 512 KiB`).

---

## 6. Read-Only Authority Verification

Verified zero modifications to `HearthAV/` and all non-`redteam/` paths (`git status --short HearthAV/` returned empty). All audit artifacts reside exclusively inside `research/hearthmesh_v1/redteam/`.
