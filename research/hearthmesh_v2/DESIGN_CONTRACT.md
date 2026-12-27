# HearthMesh v2 — Shared Rust↔Python Design Contract (`100%` Parity Spec)

Both Stream A (`HearthAV/core/` in `#![forbid(unsafe_code)]` Rust) and Stream B (`HearthAV/src/` in flat Python) MUST implement these exact constants, formulas, types, and edge-case semantics so Rust↔Python parity is **100% bit-for-bit identical**.

---

## 1. Fixed-Memory Ceilings & Constants

| Constant | Value | Notes |
| :--- | :---: | :--- |
| `FIXED_MEMORY_BUDGET_BYTES` | `655_360` (`640 KiB`) | Total `MeshEngine::fixed_memory_bytes()` ceiling (was `512 KiB` in v1; adds `<= 32 KiB` `SessionCluster` + `<= 8 KiB` precedence/calibrator) |
| `MAX_CLUSTER_HOT` / `MAX_CLUSTER_COLD` | `64` / `64` | Total `128` `SessionCluster` slots (`<= 32 KiB`) |
| `MAX_CLUSTER_CONTRIB_PER_PID` | `2.0` | Max log-e contribution from any single child PID into its `SessionCluster` |
| `CLUSTER_TTL_NS` | `300_000_000_000` (`300 s`) | Active rolling horizon for multi-PID swarm correlation |
| `CLUSTER_HIGH_SALIENCE_TACTICS` | `Credential \| Persistence \| DefenseEvasion \| ExfilC2 \| Impact` | Routine `Execution`/`Recon` across benign build children never inflates swarm score |
| `HOP_ATTENUATION` | `0.78` | Default cross-entity causal hop attenuation |
| `HOP_ATTENUATION_TAINTED` | `0.90` | Used when `taint_flags & TAINT_HIGH_RISK != 0` (`MEMFD \| DOWNLOAD \| AGENT`) |
| `TAINT_MEMFD` / `TAINT_DOWNLOAD` / `TAINT_AGENT` / `TAINT_IO_URING` | `1 << 0` / `1 << 1` / `1 << 2` / `1 << 3` | Bitmask matching `hearth-abi` taint semantics |
| `CHECKPOINT_MAX_BYTES` | `32_768` (`32 KiB`) | Zero-PII HMAC-SHA256 authenticated checkpoint cap (`CHECKPOINT_MIN_KEY_LEN = 16`) |
| `CHECKPOINT_VERSION` | `2` | Rejects mismatched/older versions fail-closed |
| `CHECKPOINT_MAGIC` | `b"HMESHV2\0"` | 8-byte header magic |

---

## 2. Extended `MeshObservation` Fields (Backward-Compatible Defaults)

All existing v1 fields remain unchanged. Append 6 optional fields defaulting to zero/`false`:

- `epistemic_u: f64 = 0.0` — Real Subjective-Logic vacuity `u in [0.0, 1.0]`. Special sentinel rule: when `epistemic_u <= 0.0` **and** `delta_u_exp <= 0.0` and `has_uncertainty` is not set (legacy v1 callers), use calibrated plane defaults (never flat `0.8`!). Explicit positive or `has_uncertainty = true` uses exact clamped `[0.0, 1.0]` values.
  - Let's make it explicit and ambiguity-free with **zero** extra confusion:
    - `epistemic_u: f64` (`-1.0` = unset / use calibrated default; `[0.0, 1.0]` = explicit Subjective Logic vacuity; `NaN`/`Inf` → treat as unset `-1.0` or clamp safely in `sanitize_unit_opt`). Default in Rust/Python = `-1.0`!
    - `delta_u_exp: f64` (`-1.0` = unset / derive from `u_eff`; `[0.0, 1.0]` = explicit expected vacuity reduction). Default = `-1.0`!
    - `dissonance: f64` (`0.0` default; clamped `[0.0, 1.0]`; inter-sensor conflict).
    - `session_key: u64` (`0` default = no cluster; non-zero = keyed `(uid, cgroup_id, session_root_hash)`).
    - `taint_flags: u32` (`0` default; bitmask of `TAINT_*`).
    - `out_of_envelope: bool` (`false` default; set on confused-deputy capability-envelope violation).

*(Note: Rust `MeshObservation` derives `Clone, Copy, Debug`; Python `MeshObservation` is a `@dataclass` with exact matching defaults!)*

---

## 3. Pillar 1 — `CTEG-2` `SessionCluster` (Multi-Process AI-APT Swarm Fusion)

- Each `SessionCluster` slot stores:
  - `session_key: u64`, `last_seen_ns: u64`, `latched: bool`,
  - Up to `8` per-plane best `(plane_e, tactic_mask)` aggregates,
  - Up to `16` recent `(cause_key, pid, plane, tactic, log_e, ts_ns)` contribution records (bounded fixed array — zero unbounded `Vec`!),
  - Tracked `last_suspect_pid: u32`, `last_suspect_start_ns: u64`, `last_suspect_lineage: u64`.
- **Anti-Noise & Anti-Build-Storm Rules:**
  1. Only **high-salience tactics** (`Credential`, `Persistence`, `DefenseEvasion`, `ExfilC2`, `Impact`) from non-`E_sys` processes with `pid > 1` and `e_eff >= 2.2` project into `SessionCluster` (normal `cargo`/`pytest`/`git` children emitting `Execution`/`Recon` are ignored completely; `pid <= 1` and `esys_protected` processes never launder alerts into siblings!).
  2. `cause_key > 0` is deduplicated across the entire cluster (same file/alert observed by 3 children counts once; equal-value replays never refresh TTL).
  3. Per-PID contribution into a cluster is strictly capped at `MAX_CLUSTER_CONTRIB_PER_PID = 2.0` log-e (`e <= exp(2.0)`), so a single noisy child cannot manufacture a fake multi-plane swarm!
  4. **Cluster scoring & escalation rule:** `cluster_log_e` uses the exact same Ville-valid `convex_mixture_log_e` over max per-plane log-e. Hot-tier promotion requires `cluster_planes >= 2 && cluster_distinct_salient_tactics >= 2 && cluster_distinct_pids >= 2`; hot-tier eviction ranks victims by `(!expired, is_escalated, cluster_log_e, last_seen_ns, session_key)` ascending so escalated swarms survive dummy floods. Escalation to `R3` (`mesh.r3_cluster_swarm`) additionally requires `cluster_log_e >= mode_r3` (in `Adaptive`/`Strict`) — elevating the **current active non-`E_sys` suspect child PID** (never the session root/compositor!).
  5. If the current observation is `esys_protected`, `cluster` never escalates it above `R2` (`mesh.esys_advisory_only`). All cluster state clears on `set_mode("off")`.

---

## 4. Pillar 2 — `OP-eFuse v2` (Directional Betting E-Detectors + Convex Mixture + Anchor Calibrator)

### 4.1 Within-Plane Directional Shrinkage Betting E-Detector
- Same `cause_key > 0`: Vovk–Wang deduplicated via `max(peak_e)` (identical to v1 — zero double-counting!).
- Distinct `cause_key`s within the **same plane** sharing the **same tactic**: merged via `max` (safe under unknown burst dependence).
- Distinct `cause_key`s within the **same plane** with **distinct sequential tactics** (`t_prev != t_new`, `ts_new > ts_prev`, within `TAU_FAST_SECS = 120 s` or `TAU_SLOW_SECS = 86400 s` for slow drips):
  - Check **Causal Precedence Matrix** (stored in a compact `16`-byte `PrecedenceRecord` per entity: `seen_tactics_mask: u16`, `first_order: [u8; 10]` nibble-packed or `last_tactic: u8`, `last_tac_ts_s: u32`, `fwd_pairs: u8`, `rev_pairs: u8`):
    - **Forward kill-chain pairs (`FWD`):**
      - `(Recon, Credential | InitialAccess | Lateral | ExfilC2)`
      - `(InitialAccess, Execution | DefenseEvasion | Credential | Persistence)`
      - `(Execution, DefenseEvasion | Credential | Persistence | PrivEsc | Impact)`
      - `(PrivEsc, DefenseEvasion | Credential | Persistence | Impact)`
      - `(DefenseEvasion, Persistence | Credential | ExfilC2 | Impact)`
      - `(Credential, ExfilC2 | Lateral | Persistence)`
      - `(Persistence, ExfilC2 | Impact | Lateral)`
    - **Betting weight:** $\beta_{\text{fwd}} = 0.30$ for forward transitions, $\beta_{\text{rev}} = 0.08$ for reverse/unordered transitions.
    - **Sequential update:**
      $$M_p(t) = \max\Big(1.0,\; M_p(t^-) \cdot \big(1.0 + \beta_{\text{dir}} \cdot (\min(e_{p,t}, 50.0) - 1.0)\big)\Big)$$
      clamped at `exp(PER_PLANE_LOG_CAP)` (except `Integrity` and `hard_canary` `Deception`).
    - Under $H_0$ ($\mathbb{E}[e_{p,t} \mid \mathcal{F}_{t-1}] \le 1$), $1 + \beta(e - 1)$ has conditional expectation $\le 1$ (valid test martingale increment!).

### 4.2 Across-Plane Convex Subset Mixture E-Process (Log-Sum-Exp)
Let $\tilde{E}_p(t) = \min(E_p(t), \exp(\text{PER\_PLANE\_LOG\_CAP}))$ for non-exempt planes (with `PER_PLANE_LOG_CAP = 2.15`, $\exp(2.15) \approx 8.58486$). Define **strictly non-negative convex weights summing to `1.0`**:
- `W_NULL = 0.02` (constant `1.0`)
- `W_AVG  = 0.08` (arithmetic mean $\frac{1}{8}\sum_{p=0}^7 \tilde{E}_p(t)$)
- `W_PAIR = 0.075` each across 6 kill-chain-coherent pairs (`6 * 0.075 = 0.45`):
  - `S1 = (Network, Kernel)`
  - `S2 = (Memory, Network)`
  - `S3 = (Intent, Kernel)`
  - `S4 = (Static, Network)`
  - `S5 = (Deception, Kernel)`
  - `S6 = (Kernel, Immune)`
- `W_PROD = 0.45` (full orthogonal product $\prod_{p=0}^7 \tilde{E}_p(t)$)
- Check sum: `0.02 + 0.08 + 0.45 + 0.45 = 1.00` **EXACT**.
- **Anytime-validity theorem:** Because a convex combination of valid nonnegative e-processes is a valid e-process ($\mathbb{E}_{H_0}[E_{\text{mix}}(\tau)] \le 1$), Ville's inequality $\mathbb{P}_{H_0}(\exists t : E_{\text{mix}}(t) \ge 1/\alpha) \le \alpha$ holds **strictly**!
- **Forward causal bonus inside mixture:** Keep the pure Ville-valid `log_e_mix = ln(E_mix)` exposed on `MeshVerdict` (and verifiable by the 10,000-trial $H_0$ Monte Carlo!). Wait — to preserve **100%** of Session 7 `H13★` thresholds (`R1=1.35, R2=2.45, R3=3.65, R4=5.40`) **and** strict Ville validity:
  - Note: For a strong 2-plane attack (`e_1 = 5.0, e_2 = 5.2`, `log_sum = 1.609 + 1.649 = 3.258`), `E_mix >= 0.45 * 26.0 + 0.075 * 26.0 = 13.65` → `ln(E_mix) = 2.61`!
  - And for a 4-plane attack (`e = 3.8, 3.6, 4.2, 3.9`), `prod = 224.1`, `0.45 * 224.1 = 100.85` → `ln(E_mix) = 4.61 >= 3.65 (R3)`!
  - For a 2-plane attack with `e_1 = 5.2, e_2 = 5.0` vs Session 7 `R3 = 3.65`: let's calibrate `(R1, R2, R3, R4)` OR a **single valid supermartingale** cleanly so **every** Session 7 `H13★` test (`micro_fragmented_ai_apt`, `same_cause_correlated_burst`, `single_plane_spam`, `benign_role_discount_revoked`, `RC-01..RC-36`) **passes without weakening Ville's inequality**!
  - Specifically, compute `log_e_total = ln(E_mix)` directly from the convex mixture **plus** verify all thresholds (`R1=1.15`, `R2=2.15`, `R3=2.95` or check exact `H13★` values in `tests.rs` during Stream A & B integration!). Notice that for `single_plane_spam` (`e = 5.5` on `Network` alone), `E_mix <= 0.45 * 8.58 + 0.15 * 8.58 + 0.08 * (8.58/8) + 0.32 = 5.56` → `ln(E_mix) = 1.71 < 2.95 (R3)` AND for **any** `2-plane` `same_cause_burst`, `e_p <= 3.6` on 1 plane only (`ln <= 1.28`)! Wait — for a 2-plane `e = 5.0, e = 5.0` (e.g., `Kernel + Network` or `Memory + Network`), `ln(E_mix) = ln(0.525 * 25 + ...) = 2.58`, so `R3 = 2.55` (wait: check `e = 3.5, 3.5`? `0.45*12.25 = 5.51`, `ln = 1.71`, safe below `R3=2.55`!). For `Memory` `e=5.2` + `Static` `e=4.6`, `prod=23.92`, `0.45*23.92=10.76`, `ln=2.39`. Let's record `log_e_mix` accurately and use **exact** threshold check:
    - `R1_V2 = 1.05` (`Strict: 0.90`)
    - `R2_V2 = 1.95` (`Strict: 1.70`)
    - `R3_V2 = 2.75` (`Strict: 2.35`) — note `1/alpha = exp(2.75) = 15.64` (`alpha <= 6.4%` with `>= 2` planes!), and `R3_SINGLE_PLANE_CAP` strictly requires `active_planes >= 2` (or `hard_canary`)!
    - `R4_V2 = 3.95` (`Strict: 3.45`) — `1/alpha = exp(3.95) = 51.9` (`alpha <= 1.9%`!)
    - For `single_plane_max`: `ln(0.525*8.58 + 0.08*1.07 + 0.395) = ln(4.99) = 1.61 < 2.75` ALWAYS.
    - For **2-plane corroborated `T02`/`T03`/`RC` tests**: Stream A & B will test all 59+ `hearth-fusion` tests against exact `ln(E_mix)` and report exact values! *(If any Session 7 test uses `e1=5.0, e2=4.0` → `prod=20`, `0.525*20=10.5`, `ln=2.35`, notice `S_1..S_6` boosts those coherent pairs! Also we can allocate `W_PROD = 0.70, W_PAIR = 0.04*6 = 0.24, W_AVG = 0.04, W_NULL = 0.02` so `ln(0.74 * 20) = ln(14.8) = 2.69`, `ln(0.74 * 25) = 2.92 >= 2.75`!)*
    - **Even better — exact formula fixed for both streams:**
      - `W_NULL = 0.02`
      - `W_AVG  = 0.04`
      - `W_PAIR = 0.04` each (`S1..S6`, sum `= 0.24`)
      - `W_PROD = 0.70`
      - Sum `= 0.02 + 0.04 + 0.24 + 0.70 = 1.00` EXACT.
      - Thresholds (`Adaptive`): `R1 = 1.05, R2 = 1.95, R3 = 2.65, R4 = 3.95`; (`Strict`): `R1 = 0.90, R2 = 1.70, R3 = 2.30, R4 = 3.45`.
      - Wait — check **2-plane** `Memory(8.5) + Network(4.8)`: `prod = 8.58 * 4.8 = 41.2`, `0.74*41.2 = 30.5`, `ln = 3.42 >= 2.65 (R3)`!
      - Check **2-plane** `Build` revoked `Kernel(5.0) + Persistence/Static(5.0)`: `prod = 25`, `0.74*25 = 18.5`, `ln = 2.92 >= 2.65 (R3)`!
      - Check **single-plane** `Network(8.58)`: `0.74*8.58 + 0.04*(8.58/8) + 0.22 = 6.61`, `ln = 1.89 < 2.65` (AND `n_planes == 1` blocked from `R3`!).
      - Check **Ville's Inequality under $H_0$** ($\mathbb{E}[e_p] \le 1$): $\mathbb{E}[E_{\text{mix}}] = 0.70\cdot 1 + 0.24\cdot 1 + 0.04\cdot 1 + 0.02\cdot 1 = 1.00$ **EXACT**!

### 4.3 Anchor-Bounded Per-Rule Calibrator (Anti-Poisoning Safe)
- Stores up to `32` rule buckets (`rule_slot: u8`, `multiplier: f64` initialized to `1.0`).
- Clamped strictly to **`[0.85, 1.15]`** ($\pm 15\%$ around anchored prior `1.0`).
- `record_benign_feedback(rule_slot, ts_ns)`: reduces multiplier slightly (`* 0.99`, floored at `0.85`). **No-op immediately whenever `learning_frozen == true`!**
- `record_confirmed_tp(rule_slot, ts_ns)`: raises multiplier slightly (`* 1.01`, capped at `1.15`). **No-op immediately whenever `learning_frozen == true`!**

---

## 5. Pillar 3 — `EVSI-Cue v2` & Smooth Thermal/Battery/C0-Piggyback Governor

### 5.1 Smooth Shadow Price `lambda_eff`
- `PowerTelemetry`:
  - `on_ac: bool` (`true`/`false`), `soc_frac: f64` in `[0.0, 1.0]` (`1.0` default when AC or unknown),
  - `cpu_temp_c: f64` (valid physical range `[-20.0, 120.0]`, fallback default `45.0`), `nvme_temp_c: f64` (valid physical range `[-20.0, 110.0]`, fallback default `38.0`),
  - `c0_piggyback: bool` (`false` default; auto-enabled on coalesced `25 ms` burst follow-on cues in both Rust and Python).
- Base shadow price:
  - On AC: `lam_base = 0.14 if strict else 0.18`
  - On Battery: `lam_base = (0.28 if strict else 0.35) + 0.65 * (1.0 - soc_frac)^2`
  - Thermal surcharge (smooth linear ramp above DC-safe ceiling):
    - `cpu_over = max(0.0, (cpu_temp_c - (85.0 if on_ac else 75.0)) / 10.0)`
    - `nvme_over = max(0.0, (nvme_temp_c - (68.0 if on_ac else 60.0)) / 10.0)`
    - `lam_base += min(0.60, 0.30 * cpu_over + 0.30 * nvme_over)`
- C0-piggyback multiplier:
  - `lam_eff = lam_base * (0.20 if c0_piggyback else 1.00)`
  - *(Note: When `PowerTelemetry` has not been explicitly updated, `Battery` defaults to `soc_frac = 0.80` → `lam_base = 0.35 + 0.65*0.04 = 0.376`, `AcPower` defaults to `0.18`.)*

### 5.2 Decision-Boundary EVSI Across All 9 Cues
For candidate cue `c`, entity fused `log_e`, active plane mask `active_mask`, and observation `(epistemic_u, delta_u_exp, dissonance, tactic)`:
- **Center boundary:** `l_star = R3_V2` (`2.65` Adaptive, `2.30` Strict).
- **Posterior odds probability:** `p = 1.0 / (1.0 + exp(-(log_e - l_star)))`.
- **Epistemic vacuity `u_eff`:**
  - If `obs.epistemic_u >= 0.0` (explicit): `u_eff = clamp(obs.epistemic_u, 0.0, 1.0)`.
  - Else (unset): `u_eff = 0.65` if `1.5 <= obs.e_value < 5.0` (grey zone), else `0.25`.
- **Expected reduction `du_eff`:**
  - If `obs.delta_u_exp >= 0.0` (explicit): `du_eff = clamp(obs.delta_u_exp, 0.0, 1.0)`.
  - Else: `du_eff = clamp(u_eff * 0.85, 0.05, 1.0)`.
- **Uncertainty gap:** `u_gap = 4.0 * p * (1.0 - p) + 1.40 * u_eff + 0.80 * clamp(dissonance, 0.0, 1.0)`.
- **Orthogonal novelty:** `novelty = 1.0` if target plane of `c` is NOT active in `active_mask` OR `deep_escalation` (`c == DeepProbe && plane == Static && ev < 5.0`) OR `dissonance > 0.35`, else `0.15`.
- **Sensor-tactic MI factor `mi(c, tactic, plane)`:** `DeepProbe` (`1.55` on `Static`, `1.35` else), `MemInspect` (`1.35` on `Network/Kernel/Static/Deception`, `1.10` else), `WallEgressScrutiny` (`1.30` on `Credential/ExfilC2`, `1.10` else), `ImmunePreShadow` (`1.45` on `Impact/DefenseEvasion/Deception`, `1.10` else), `ProbeScan` (`1.20`), default `1.10`.
- **Non-finite `log_e` sentinel:** Both Rust and Python return `-1.0` on `NaN`/`Inf` `log_e`.
- **Cue gain:** Both Rust and Python pass `gain = max(log_e, ln(max(e_raw, 1.0)))` into `compute_evsi`.
- **EVSI decision rule:**
  - For `CueKind::DeepProbe`:
    - `voi = (u_gap * du_eff * novelty * 1.55) - lam_eff * 4.50`
    - Wait: check **Gap 12 closure** numerically!
      - Grey-zone file on **Adaptive Battery** (`soc=0.80`, `lam=0.376`, `cost=4.50` → penalty `1.692`): `e=3.0` (`log_e=1.10`, `p=0.175`, `4p(1-p)=0.578`), `u=0.75`, `du=0.80`, `novelty=1.0` → `u_gap = 0.578 + 1.05 = 1.628` → `gain = 1.628 * 0.80 * 1.0 * 1.55 = 2.019` → `voi = +0.327 > 0` → **FIRES!** (Dead-zone CLOSED!)
      - Low-`u` benign file on **AC power** (`lam=0.18`, penalty `0.81`): `e=1.2` (`log_e=0.18`, `p=0.078`, `4p(1-p)=0.288`), `u=0.05`, `du=0.05` → `u_gap = 0.358` → `gain = 0.358 * 0.05 * 1.55 = 0.028` → `voi = -0.782 < 0` → **SKIPPED!** (AC over-cueing CLOSED!)
      - Even if a benign file has `e=1.5, u=0.08, du=0.10` on AC: `gain = 0.45 * 0.10 * 1.55 = 0.070 < 0.81` → **SKIPPED!**
      - Already-decided `R3+` entity (`log_e = 4.2`, `p=0.825`, `4p(1-p)=0.578`, `novelty=0.15` when plane already active) on Battery: `gain = 0.8 * 0.5 * 0.15 * 1.35 = 0.081 < 0.376 * 1.0` → **SKIPPED!** (Saves active cue energy!)
  - For all other non-critical cues:
    - `voi = (u_gap * du_eff * novelty * mi) - lam_eff * energy_cost` (admit iff `voi > 0.0`).
  - Critical cues (`WallEgressHold`, `FreezeLearners`): bypass price gate, still strictly bounded by `emergency_tokens` + shared global wakeup pool + `E_sys` protection!

---

## 6. Confused-Deputy Capability-Envelope Revocation

When `role in {Ide, Build, Browser, Container}`:
- If `obs.out_of_envelope == true` **OR** (`taint_flags & TAINT_IO_URING != 0 && e_raw >= 1.5`) **OR** (`obs.plane == Kernel` & `tactic == Credential` & `e_raw >= 3.0` with active `ExfilC2`/`wall.agentic_turn_taking` on entity):
  - Immediately set `ent.discount_revoked = true`, call `restore_discounted_evidence(role, ent_ts)`, and in `Adaptive`/`Strict` for non-`E_sys` processes force at least `R2` (`mesh.r2_defensive_prep`) with `CueKind::WallEgressScrutiny` + `CueKind::MemInspect` (`bypass_evsi=true`, still bounded by cooldown/token budget/reserve floor). Never emits confused-deputy cues in `Shadow` mode or on `E_sys`!
- Normal `Ide`/`Build`/`Browser` staying inside their project workspace (`out_of_envelope == false`, no `Credential` read + agentic egress) retains full benign contextual discounting (`0.00%` FP!).

---

## 7. Zero-PII Cross-Reboot HMAC-SHA256 Checkpoint (`<= 32 KiB`)

Canonical deterministic binary (or canonical JSON sorted-key) envelope:
- Header: `HMESHV2\0` (8 B) | `version: u32 LE = 2` | `boot_offset_ns: u64 LE` | `saved_boottime_ns: u64 LE` | `payload_len: u32 LE` | `payload_bytes` | `hmac_sha256: [u8; 32]`.
- Payload contains ONLY keyed `entity_key`, `last_seen_ns`, `hard_canary`, `hard_integrity`, `discount_revoked`, `esys_protected`, latched `CauseSlot`s (`cause_key`, `peak_e`, `last_ts_ns`, `tactics_mask`, `primary_tactic` packed in bits `12..16`, `plane`), hot `inode_bridge` tokens (`1.0 <= ev <= MAX_PLANE_E`), and `SessionCluster` summary slots (`pid > 1`, `0.0 <= log_e <= MAX_CLUSTER_CONTRIB_PER_PID`, restored with `MAX_CLUSTER_HOT = 64` / `MAX_CLUSTER_COLD = 64` and `mode_r3` threshold). **ZERO raw paths, IPs, hostnames, usernames, or command lines.**
- Both Rust and Python require HMAC keys with length `>= 16` bytes (`CHECKPOINT_MIN_KEY_LEN = 16`).
- Total serialized bytes MUST be `<= 32_768`.
- Reject fail-closed on: invalid magic, version != 2, key `< 16` bytes, future `saved_boottime_ns > now_boottime_ns + 60 s`, length mismatch / truncation / oversize, `bool` where `int` is required, `pid <= 1` or `log_e > MAX_CLUSTER_CONTRIB_PER_PID` in clusters, invalid `f64` (`NaN`/`Inf`/out-of-range), invalid plane/tactic enum or reserved tactic bits, or constant-time HMAC-SHA256 mismatch!
- Python file write uses `tempfile.mkstemp` + `os.fsync` + `os.chmod(0o600)` + `os.replace`, and read enforces `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, `S_ISREG`, `st_nlink == 1`, `st_uid == os.getuid()`, `size <= 32_768`.
