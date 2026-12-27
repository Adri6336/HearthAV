# HearthMesh v2 — Round 3b Final Independent Read-Only Sign-Off (Law 5)

- **Branch:** `research/hm2/redteam-r3b` (branched from `research/hearthmesh-v2` at `574d015`)
- **Scope:** Full read-only sign-off re-running Round 1 (`46` probes: `34` replay + `12` special), Round 2 (`16` unseen probes), and Round 3 (`12` unseen probes) — **`74` total Red-Team probes** — against live Python (`HearthAV/src/monitoring/hearth_mesh*.py`) and live compiled `--release` Rust (`HearthAV/core/crates/hearth-fusion` inside `--network none hearthav-lab:phase3`, `$HOME/.cargo` read-only at `/opt/cargo_cache`, `HearthAV/core` read-only at `/work/core`).
- **Artifacts:** [round3_signoff_results.json](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/research/hearthmesh_v2/redteam/round3_signoff_results.json), [ROUND3_SIGNOFF.md](file:///home/self/.gemini/antigravity/worktrees/2240d183-b317-4746-9f26-2fdb8e8e73ed/subagent-Independent-Red-Team-Auditor-R2-self-c4811aa0/research/hearthmesh_v2/redteam/ROUND3_SIGNOFF.md)
- **Final Law 5 Verdict:** **UNCONDITIONAL `ACCEPT`**

> [!IMPORTANT]
> **`HearthAV/` & Prior Artifact Integrity:** `git status --short HearthAV/` is **100% empty** (strictly read-only). None of the committed `round1_*`, `round2_*`, `round3_audit.py`, `round3_results.json`, or `ROUND3_AUDIT.md` files were modified (`r1_signoff.json` and `r2_signoff.json` wrote strictly to `/tmp/`).

---

## 1. Final Sign-Off Scorecard (`74` Total Red-Team Probes)

| Suite | Result | Gate | Status |
| :--- | :---: | :---: | :---: |
| Round 1 Replay (`34` probes) | **`34 / 34` `EQ` parity**, **`max \|Δlog_e\| = 0.0000`** | `34 / 34`, `0.0000` | **PASS** |
| Round 1 Special Suites (`12` suites) | **`12 / 12` PASS**, `p99 = 5.29 µs`, `RAM = 603,392 B` | `12 / 12` | **PASS** |
| Round 2 Unseen Probes (`16` probes) | **`0 CRIT · 0 HIGH`**; all `RC2-01`..`RC2-07` closed; `EVSI 70-matrix max diff = 0.000000`; `p99 = 5.40 µs` | All closed | **PASS** |
| Round 3 Unseen Probes (`12` probes) | **`12 / 12` PASS** (**`0 CRIT · 0 HIGH · 0 MED · 0 LOW`**) | `0 CRIT / HIGH / MED` | **PASS** |
| SHA-256 Disjointness (`74` total RT probes) | **`0` overlap** (`R1`: `0/34` vs `68`; `R2`: `0/16` vs `102`; `R3`: `0/12` vs `118` prior union) | `0` overlap | **PASS** |
| Benign-Twin FPR (R1 + R2 + R3) | **`0.00%` FPR** (`max_level = 0`, `r2_plus = 0` in Py & Rs on `RT2B_15` & `RT2C_11`) | `0.00%` FPR | **PASS** |
| Mixed Stress Latency & RAM (`RT2C_12`) | Rust **`p50 = 1.74 µs` / `p99 = 3.34 µs`**, **`RAM = 603,392 B`** | `p99 <= 50 µs`, `RAM <= 655,360 B` | **PASS** |
| `HearthAV/` Cleanliness | `git status --short HearthAV/` **empty** | Clean | **PASS** |

---

## 2. Confirmation of Round 3 Fixes (`574d015`)

- **`RC3-01` CLOSED (`RT2C_10_10TACTIC_DOUBLE_RT`):**
  - Python `hot`: `L3 mesh.r3_corroborated_stasis`, **`log_e = 3.8663`**, `cues = ['cue.mem_inspect']`, `planes = 2`, **`tactics = 10`**
  - Rust `hot`: `L3 mesh.r3_corroborated_stasis`, **`log_e = 3.8663`**, `cues = ['cue.mem_inspect']`, `planes = 2`, **`tactics = 10`**
  - Cold entity: `0.6233 == 0.6233` (`L0`, `planes = 1`, `tactics = 0`)
  - **`Py == Rs` exact (`|Δlog_e| = 0.0000`, `tactics = 10` preserved!).**
- **`RC3-02` CLOSED (`RT2C_07_CL_COUNT_BOUNDARY`):**
  - Python: `cl_128_accepted = true` (`hot = 64`, `cold = 64`), **`cl_129_accepted = false`** (`hot = 0`, `cold = 0` — fail-closed, zero partial mutation)
  - Rust: `cl_128_accepted = true`, **`cl_129_accepted = false`**
- **Round 2 re-check footnotes (previously independently verified benign/bounded):**
  - `CHK_09_MT_DRIFT` (`0.0001`): `Py == Rs == 1.3276` (`tactics = 2`, `[cue.mem_inspect]`, `|Py - Rs| == 0.0000`); the `0.0001` vs baseline (`1.3275`) is purely the `16 s` import pause shifting slot ages by `16 s` over `TAU_SLOW = 86,400 s`.
  - `CHK_10_RS_100_CL`: Safely bounded (`128` accepted, `129` rejected in both Py & Rs; `hot <= 64, cold <= 64`).

---

## 3. Final Law 5 Sign-Off

**UNCONDITIONAL `ACCEPT`.** All Round 1 (`RC-01`..`RC-14`), Round 2 (`RC2-01`..`RC2-07`), and Round 3 (`RC3-01`, `RC3-02`) findings are closed with exact Rust↔Python parity, zero SHA-256 overlap across all `74` independent probes, `0.00%` benign-twin FPR, `p99 = 3.34 µs` (`<= 50 µs`), `RAM = 603,392 B` (`<= 655,360 B`), and `HearthAV/` untouched by the audit.
