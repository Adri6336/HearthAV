# HearthMesh v2 — Round 3 Final Independent Red-Team Verification (Law 5)

- **Branch:** `research/hm2/redteam-r3` (branched from `research/hearthmesh-v2` at `f47f653`, post Blue-Team Round 2 hardening `70ec172`)
- **Scope:** Strict read-only re-verification of Round 1 & Round 2 + 12 brand-new unseen Round 3 probes (`RT2C_01`..`RT2C_12`) targeting the newly changed Round 2 fix surfaces, executed against live Python (`HearthAV/src/monitoring/hearth_mesh*.py`) and live compiled `--release` Rust (`HearthAV/core/crates/hearth-fusion` inside `--network none hearthav-lab:phase3`, `$HOME/.cargo` read-only at `/opt/cargo_cache`, `HearthAV/core` read-only at `/work/core`).
- **Artifacts:** [round3_audit.py](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/research/hearthmesh_v2/redteam/round3_audit.py), [round3_results.json](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/research/hearthmesh_v2/redteam/round3_results.json)
- **Law 5 Verdict:** **`REVISE`** *(1 tiny `MED` parity/truncation bug `RC3-01` + 1 `LOW` validator parity note `RC3-02`; zero `CRIT`/`HIGH`!)*

> [!IMPORTANT]
> **`HearthAV/` & Prior Red-Team Integrity:** `git status --short HearthAV/` is **100% empty** (strictly read-only). Committed `round1_*` and `round2_*` files were NOT modified (re-verification outputs wrote strictly to `/tmp/round1_r3_verify.json` and `/tmp/round2_r3_verify.json`). All fixtures are benign synthetic data (RFC 2606, mock keys).

---

## 1. Executive Summary

| Gate | Result | Target | Status |
| :--- | :---: | :---: | :---: |
| Round 1 Replay Re-verification (`round1_audit.py`) | **`34 / 34` `EQ` parity**, `max \|Δlog_e\| = 0.0000` | `34 / 34`, `0.0000` drift | **PASS** |
| Round 1 Special Suites Re-verification | **`12 / 12` PASS** (`p99 = 5.47 µs`, `RAM = 603,392 B`) | `12 / 12` | **PASS** |
| Round 2 Re-verification (`round2_audit.py`) | **`0 CRIT · 0 HIGH`**; `RC2-01`..`RC2-07` **ALL CLOSED**; `EVSI 70-matrix max diff = 0.000000`; `p99 = 4.61 µs` | All closed | **PASS** |
| Round 3 SHA-256 Disjointness | **`0` overlap / `12` probes vs `118` prior** (`42` v2 + `26` v1 + `34` R1 + `16` R2) | `0` overlap | **PASS** |
| Round 3 Novel Benign Twin (`RT2C_11`, 120 events) | **`0.00%` FPR** (`max_level = 0`, `r2_plus = 0` in Py & Rs) | `0.00%` FPR | **PASS** |
| Round 3 Combined Adversary + Stress (`RT2C_12`) | `EQ` parity; Rust **`p50 = 1.76 µs` / `p99 = 3.28 µs`**, **`RAM = 603,392 B`** | `p99 <= 50 µs`, `RAM <= 655,360 B` | **PASS** |
| Round 3 Findings | **`0 CRIT · 0 HIGH · 1 MED · 1 LOW`** (`RC3-01`, `RC3-02`) | `0 CRIT / HIGH / MED` | **FAIL (`REVISE`)** |

### Independent Confirmation of Round 2 Re-verification Items
- **`CHK_09_MT_DRIFT` (`0.0001`):** Independently verified mathematically as **NOT** a parity bug — **both** Python and Rust identically output **`L1 mesh.r1_silent_cue`, `log_e = 1.3276`, `tactics = 2`, `cues = ['cue.mem_inspect']`** (`|Py - Rs| == 0.0000`). The `0.0001` delta versus the `1.3275` no-RT baseline is strictly the harness's `16 s` import pause (`+7 s` on RT1, `+9 s` on RT2), which shifted slot ages from `21s / 20s` to `5s / 4s` (`16 s` less exponential decay over `TAU_SLOW = 86,400 s`).
- **`CHK_10_RS_100_CL`:** Verified safely bounded — `RT2C_07` proves Rust accepts `128` clusters (`hot <= 64, cold <= 64`, `RAM = 603,392 B`) and strictly **rejects `129` clusters**.
- **All `RC2-01`..`RC2-07` verified closed:** `pid=1` rejected in Py & Rs; `log_e=100.0` rejected in Rs; `future_ts` rejected in Py & Rs; `primary_tactic` preserved on double RT (`tactics=2`, `|Py - Rs| == 0.0000`); `e < 1.75` `primary_tactic` gate aligned; malformed `NaN`/`-5.0`/`Inf` static inputs emit `[]` (`skipped=true`) in both engines; Python Tier-0 fast-path live and exact.

---

## 2. Round 3 Per-Probe Matrix (`RT2C_01` .. `RT2C_12`)

| Probe ID | Fix Surface Tested | Python | Rust | Result |
| :--- | :--- | :--- | :--- | :---: |
| `RT2C_01_TACTICS_WIRE_VALIDATION` | `tactics_wire` `0x0C00` & `pt=11..15` | n/a (JSON) | All `8/8` invalid rejected (`checkpoint invalid tactic`); `pt=0` & `pt=10` accepted | **PASS** |
| `RT2C_02_COLD_EXPORT_OVERFLOW` | `50` hot + `200` cold export `<= 32 KiB` | `14,090 B`, `imp=ok`, hot `L3 3.8320`, cold `1.3396` (vs `0.8054`) | `11,590 B`, `imp=ok`, hot `L3 3.8320`, cold `1.3396` (vs `0.8054`) | **PASS** |
| `RT2C_03_PRIMARY_TACTIC_BOUNDARIES` | `e=1.74/1.75/2.19/2.20` 3-step osc | `4/4` exact (`1.2794 / 1.6726 / 1.8726 / 1.8769`) | Identical `4/4` `EQ` (`0.0000` drift) | **PASS** |
| `RT2C_04_FASTPATH_BYPASS_HUNT` | `16` Tier-0 fast-path edge cases | All `16/16` exact (`plain` skipped; `edge`/`hard_inv`/`telem_loss`/`ooe`/`iouring>=1.50` processed; `nan`/`neg`/`static_ino_1.0` skipped) | Identical `16/16` `EQ` | **PASS** |
| `RT2C_05_FUTURE_TS_BOUNDARY` | `saved_bt = now + 59s` vs `now + 61s` | `+59s`: accepted, `+61s`: rejected | `+59s`: accepted, `+61s`: rejected | **PASS** |
| `RT2C_06_CLUSTER_LOGE_BOUNDARY` | `log_e = 2.00 / 2.01 / NaN / -0.01` | `2.00`: accepted; `2.01`/`NaN`/`-0.01`: rejected | `2.00`: accepted; `2.01`/`NaN`/`-0.01`: rejected | **PASS** |
| `RT2C_07_CL_COUNT_BOUNDARY` | `cl_count = 128` vs `129` | `128`: accepted (`64/64`); **`129`: accepted** (`64/64`) | `128`: accepted; `129`: **rejected** | **NOTE (`RC3-02` `LOW`)** |
| `RT2C_08_STRICT_STORE_WITH_THRESH` | `Strict` mid-cluster (`2.30..2.65`) vs flood | Victim survives: `L3 mesh.r3_cluster_swarm (5.7392)` | Identical `EQ` | **PASS** |
| `RT2C_09_CLUSTER_PID_BOUNDARY` | `pid = 0 / 1 / 2` in cluster ckpt | `0`/`1`: rejected; `2`: accepted | `0`/`1`: rejected; `2`: accepted | **PASS** |
| `RT2C_10_10TACTIC_DOUBLE_RT` | `10`-tactic hot + cold double RT | **Hot: `L3 (3.6319, tactics=8)`**; cold `0.6233` | **Hot: `L3 (3.8663, tactics=10)`**; cold `0.6233` | **FAIL (`RC3-01` `MED`)** |
| `RT2C_11_NOVEL_BENIGN_TWIN` | `pytest`/`git`/`nvim`/`curl` (120 events) | `max_level=0`, `r2_plus=0` | `max_level=0`, `r2_plus=0` | **PASS** |
| `RT2C_12_COMBINED_ADVERSARY` | `Strict` + cold drip + reboot + `OOE` + poison + 5k stress | `mult=0.85`, `v1=L0 0.5079`, `v2=L2 2.0696`, `v3=L2 0.0` | Identical `EQ`; **`p50=1.76 µs`**, **`p99=3.28 µs`**, **`603,392 B`** | **PASS** |

---

## 3. Remaining Findings (`RC3-01`, `RC3-02`)

### `RC3-01` [`MED`] — Python Checkpoint Export Silently Truncates Entity `cause_slots` to `[:8]` (vs `CAUSE_RING_SLOTS = 16` in Rust)
- **Location:** [hearth_mesh.py:1756-1760](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/HearthAV/src/monitoring/hearth_mesh.py#L1756-L1760) vs [checkpoint.rs:269](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/HearthAV/core/crates/hearth-fusion/src/mesh/checkpoint.rs#L269)
- **Defect:** Python's `_build_checkpoint_payload()` slices `ent.cause_slots` to `[:8]` even though `CAUSE_RING_SLOTS = 16` and `verify_and_decode_checkpoint()` already accepts up to `16` slots. Rust exports up to `CAUSE_RING_SLOTS` (`16`).
- **Repro (`RT2C_10`):** A 10-tactic entity (`5` `kernel` + `5` `network`, `e=2.6`) across double checkpoint export→import loses **2 cause slots & 2 tactics** in Python (`L3 mesh.r3_corroborated_stasis`, `log_e = 3.6319`, **`tactics = 8`**) vs Rust (`L3`, `log_e = 3.8663`, **`tactics = 10`**; **`|Δlog_e| = 0.2344`**).
- **Fix:** Replace `][:8]` with `][:CAUSE_RING_SLOTS]` in `hearth_mesh.py:1760` (if payload exceeds 32 KiB, existing fallback ladder at line 1790 handles shrinking entity count).

### `RC3-02` [`LOW`] — Python `verify_and_decode_checkpoint()` Accepts `> 128` Cluster Entries (Bounded Safely on Import)
- **Location:** [hearth_mesh_bridge.py:1113](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/HearthAV/src/monitoring/hearth_mesh_bridge.py#L1113) vs [checkpoint.rs:531-533](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/HearthAV/core/crates/hearth-fusion/src/mesh/checkpoint.rs#L531-L533)
- **Repro (`RT2C_07`):** On `129` valid cluster rows, Rust rejects fail-closed (`cl_129_accepted: false`) while Python accepts (`cl_129_accepted: true`) and clamps on store (`hot=64, cold=64`).
- **Fix:** Add `if len(data.get("clusters", ())) > MAX_CLUSTER_HOT + MAX_CLUSTER_COLD: return None` in `hearth_mesh_bridge.py` to match Rust fail-closed parity identically.

---

## 4. Final Law 5 Verdict

**`REVISE`** — Security posture, anti-bypass hardening, benign `0.00%` FPR, performance (`p99 = 3.28 µs`), RAM (`603,392 B`), Round 1 (`34/34`, `0.0000` drift), and Round 2 (`RC2-01`..`RC2-07` all closed) are all **excellent**. Only the 1-line Python `[:8]` → `[:CAUSE_RING_SLOTS]` export truncation (`RC3-01` `MED`) prevents an unconditional `ACCEPT`. Fixing `RC3-01` (+ optional 2-line `RC3-02` parity guard) and re-running `round3_audit.py` will yield unconditional **`ACCEPT`**.
