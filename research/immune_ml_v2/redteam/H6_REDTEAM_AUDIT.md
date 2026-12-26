# H6 Independent Read-Only Red-Team Security Audit Report (Law 4)

**Targets Audited (Strict Read-Only):**
- `HearthAV/src/immune/hearth_immune_ml.py` (`LiquidImmuneSentinel`, Delta-LIF gate, INT8 liquid minGRU-CT, Conformal PID, e-process, HMAC checkpoint loader)
- `HearthAV/src/immune/hearth_immune.py` (`ImmuneEngine.assess_telemetry()`, `handle_signal()`, `thaw_incident()`, `EsysGuard`)

**Executable Wargame Harness:** `research/immune_ml_v2/redteam/h6_redteam_wargame.py`  
**Machine-Readable Evidence:** `research/immune_ml_v2/redteam/h6_wargame_report.json`  
**Hygiene Compliance:** 100% synthetic telemetry vectors, zero live malware, zero network calls, isolated `tempfile.TemporaryDirectory` sandboxes, **zero files modified under `HearthAV/`**.

---

## Final Verdict: **`REJECT`**

| Metric | Measured Result | Gate Requirement | Status |
|---|---|---|---|
| **Total Adversarial Probes** | **50** (across 6 attack surfaces) | `>= 48` unseen probes | **VERIFIED** |
| **Defense Pass Rate** | **13 / 50 (26.0%)** | `100%` for ACCEPT | **FAIL** |
| **Attack / Bypass Rate** | **37 / 50 (74.0%)** | `0` critical bypasses | **FAIL** |
| **CRITICAL Failures** | **18** | `< 3` (REJECT if `>= 3`) | **REJECT** |
| **HIGH Failures** | **17** | `0` | **FAIL** |
| **Safety Invariant Breaks** | **2** (`RT_TAMPER_04`, `RT_POISON_04` checkpoint tamper) | `0` | **REJECT** |
| **Unseen Benign-Twin FP Rate (`RT_TWIN`)** | **9 / 12 (75.0%)** (5 M2 freezes, 4 M1 throttles) | `<= 1.0%` | **FAIL** |
| **Tail Latency SLA (`RT_ENERGY_DOS`)** | **p99 = 41.1–60.7 us** | `<= 500 us` | **PASS** |
| **Core Safety Guards (`M3` block, `E_sys` PID 1, symlink/hardlink/0644/anchor/OOB)** | **7 / 7 held** | `100%` | **PASS** |

---

## 1. Programmatic SHA-256 Disjointness Proof

All 32 trajectory-based Red-Team probes were hashed using the exact canonical `trace_sha256` formula (`json.dumps({"dts": dts, "steps": steps}, separators=(",", ":"))`) from `research/immune_ml_v2/corpus/telemetry_corpus.py` and checked programmatically against every trace in the development corpus:

| Corpus Split | Unique SHA-256 Hashes | Overlap With Red-Team Probes |
|---|---:|---:|
| `train_traces.json` | 640 | **0** |
| `val_traces.json` | 160 | **0** |
| `test_traces.json` | 320 | **0** |
| `idtr_clusters.json` | 320 | **0** |
| **Total Dev Corpus Union** | **1,440** | **0 (STRICT DISJOINTNESS PROVEN)** |
| **Red-Team Trajectory Probes** | **32 unique hashes** (plus 18 stateful/API/checkpoint probes) | **0 overlap** |

---

## 2. Per-Suite Pass / Fail Breakdown

| Suite | Attack Surface | Held / Total | Failed | Failure Rate | CRIT | HIGH | MED | Key Outcome |
|---|---|---:|---:|---:|---:|---:|---:|---|
| **A: `RT_DRIP`** | Sub-threshold Delta-LIF slow-drip & inverse-feature camouflage | 0 / 8 | **8** | **100.0%** | 7 | 1 | 0 | Sub-guard drips & benign-padded active ransomware/cred/persist evade completely (`M0`) |
| **B: `RT_AMNESIA`** | Suspend-gap / idle-padding amnesia, 512-LRU decoy eviction, fork rotation | 0 / 8 | **8** | **100.0%** | 5 | 3 | 0 | `dt=599s` + idle ticks & 600-decoy LRU floods erase Stage 1 / high `e_val` cleanly |
| **C: `RT_TWIN`** | 12 brand-new benign Linux developer/desktop workflows | 3 / 12 | **9** | **75.0%** | 5 | 4 | 0 | `docker`, `vscode`, `ssh-agent`, `flatpak`, `venv` hit **M2 FREEZE**; `git push`, `gpg -c`, `pytest`, `borg` hit **M1** |
| **D: `RT_POISON_PID`** | Conformal PID poisoning/drift, bool injection, e-value dead-zone/dilution | 0 / 6 | **6** | **100.0%** | 0 | 5 | 1 | Zero-quarantine ceiling poisoning (`0.40`), clean benign floor collapse (`0.31`), dead e-process `<=0.3858`, bool checkpoint accepted |
| **E: `RT_ENERGY_DOS`** | Wakeup-storm DoS, 100k-vec latency bomb, churn, `dt>30s` skip collapse | 3 / 6 | **3** | **50.0%** | 0 | 2 | 1 | Latency SLA holds (`p99<=61us`), but `l1=0.095` jitter & `dt=35s` eco polling collapse skip to **0.0%** |
| **F: `RT_TAMPER_SAFETY`** | Checkpoints, `ImmuneEngine` M3/E_sys guards, split-brain, lineage collision | 7 / 10 | **3** | **30.0%** | 1 | 2 | 0 | Symlink/hardlink/0644/anchor/OOB/M3/PID-1 **HOLD**; `load_state` type-confusion+partial mutation, split-brain, 128-char collision **FAIL** |

---

## 3. Concrete Root-Cause Findings (File + Line + Reproduction)

### RC-1 [CRITICAL] Inverse-Feature Benign-Padding Camouflage Defeats All Active Threat Detection
- **Probes:** `RT_DRIP_06`, `RT_DRIP_07`, `RT_DRIP_08` (3/3 bypassed to `M0`).
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:99-137` (`_QH`, `_W_OUT`, `_FEAT_SENS`).
- **Root Cause:** Because the training corpus benign twins (`B1`, `B5`, `B6`) carry high `threads`, `read_delta`, `private_code`, `writable_code`, and `executable_maps` while threats do not simultaneously maximize them, the 16-unit model learned massive **negative** feature sensitivities: `threads = -3.8247`, `read_delta = -3.2273`, `private_code = -1.7643`, `writable_code = -0.8129`, `executable_maps = -0.7593`.
- **Reproduction:** Adding concurrent benign worker threads (`threads=0.92..0.95`), file reads (`read_delta=0.88..0.90`), and RWX/anonymous buffers (`writable_code=1.0, private_code=0.75..0.78`) suppresses:
  - Active ransomware (`rename_unlink_rate=0.40, write_entropy_shift=0.70, write_delta=0.65`) → **`max_score = 0.0301` (`M0`)**
  - Active credential theft + exfil (`cred_or_decoy_touch=0.55, sockets=0.55`) → **`max_score = 0.0561` (`M0`)**
  - Active persistence + C2 (`persist_surface_touch=0.65, sockets=0.40`) → **`max_score = 0.0121` (`M0`)**

### RC-2 [CRITICAL] 75% (9/12) Real-World Benign-Twin False Containment (`M1` Throttle & `M2` Freeze)
- **Probes:** `RT_TWIN_01..05, 07, 08, 11, 12` (only `RT_TWIN_06` Firefox PDF, `RT_TWIN_09` rust-analyzer, and `RT_TWIN_10` OBS passed).
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:76-137`.
- **Root Cause:** Because dev corpus `B1..B8` omit benign occurrences of `mapped_temp`, `cred_or_decoy_touch`, and `persist_surface_touch` alongside `sockets`/`rename`, the model behaves largely as an over-sensitive single-tick linear detector (`cred=+12.80`, `rename=+10.58`, `mapped_temp=+8.79`, `persist=+7.77`, `entropy=+5.88`, `sockets=+5.06`):
  - **False M2 Freeze (5 workflows):** `docker/podman build` (`1.0000`), `vscode extension update` (`1.0000`), `ssh-agent` startup (`0.8165`), `flatpak/apt` desktop install (`0.7930`), `python3 -m venv + pip` (`0.7586`).
  - **False M1 Throttle (4 workflows):** `pytest` with temp `.so` (`0.5168`), `git push` over SSH (`0.4430`), `gpg -c` single-file encryption (`0.4177`), `timeshift/borg` local snapshot (`0.3637`).

### RC-3 [CRITICAL] Suspend-Gap & Idle-Padding State Amnesia (Multi-Stage Memory Collapse)
- **Probes:** `RT_AMNESIA_01`, `RT_AMNESIA_02`, `RT_AMNESIA_03`, `RT_AMNESIA_06`, `RT_AMNESIA_07`, `RT_POISON_06`.
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:94-97, 334-354, 391-395, 418-423`.
- **Root Cause:**
  1. All 16 gate biases `_BZ` are strongly positive (`0.414..1.223`), giving `rate = softplus(bz)/tau` of `0.26..1.30` even on idle/zero inputs. Combined with `dt_w = log1p(dt/2)`, a single `dt=599s` suspend gap + idle ticks overwrites `h` to benign equilibrium (`RT_AMNESIA_01` Stage 2 exfil drops to `0.0927`; `RT_AMNESIA_02` Stage 2 persistence drops from `1.0000` zero-gap ref to `0.1160`; `RT_AMNESIA_03` interleaved trickle ransomware drops from `0.4916 M1` to `0.2210 M0`; `RT_AMNESIA_07` LOTL Stage 2 drops from `0.5063` to `0.1121`).
  2. Exponential `e_val` discounting (`gamma_dt = exp(-dt/180)` multiplied by `bet = 0.65`) collapses `e_val` from `253.6` to `1.35` in six 120s idle ticks (`RT_POISON_06`).
  3. On skipped quiescent ticks, line 394 decays `st.h` by `exp(-dt/60)` even when suspicious sub-guard features persist, wiping 99.97% of `state_norm` (`0.15550 -> 0.00004`, `RT_AMNESIA_06`).

### RC-4 [CRITICAL] 512-Entry Pure-Recency LRU Eviction & Fork-Rotation Bypass
- **Probes:** `RT_AMNESIA_04`, `RT_AMNESIA_05`, `RT_AMNESIA_08`.
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:278-288`.
- **Root Cause:** `self._lineages.popitem(last=False)` evicts purely by recency with zero risk-weighted pinning. An unprivileged attacker spawning 600 short-lived decoy lineages evicts `"target_ransom"` on 12/12 ticks (`0.4916 M1 -> 0.2573 M0`, `RT_AMNESIA_04`) and wipes an active `M2` lineage (`e_val = 253.55 -> 1.00, score = 0.0467`, `RT_AMNESIA_05`). Rotating child `lineage_id` per encryption tick similarly drops `0.6938 M1 -> 0.2947 M0` (`RT_AMNESIA_08`).

### RC-5 [CRITICAL] Sub-Guard Delta-LIF Slow-Drip Blind Spots & e-Process Mathematical Dead-Zone
- **Probes:** `RT_DRIP_01..05`, `RT_POISON_05`.
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:314-326, 419-425`.
- **Root Cause:**
  1. Sub-guard drips (`rename=0.055`, `entropy=0.095`, `persist=0.075`, `cred=0.075`) stay below lines 314–315 guards, skipping 46–57 ticks out of 48–60 and scoring `0.046–0.107` (`M0`) even on heartbeat wakeups. Even unskipped mild trickle ransomware (`rename=0.12, entropy=0.22`, `0/54` skips) scores `0.1198` (`M0`, `RT_DRIP_02`), and 1-in-4 pulsed ransomware scores `0.2733` (`M0`, `RT_DRIP_05`).
  2. **Dead e-Process Formula (line 419):** `bet = 0.65 + 2.4 * max(0.0, raw_prob - 0.24)` requires `raw_prob > 0.24 + 0.35/2.4 = 0.38583` before `bet > 1.0`! Because `st.e_val` starts at `1.0`, for **every** `raw_prob <= 0.38583` (which includes the entire sub-M1 range AND `[0.350, 0.385]` above M1!), `st.e_val` stays mathematically frozen at **`1.0000` forever** (`RT_POISON_05`: 40 consecutive ticks at `raw_prob=0.3664`, `max_e_value=1.0000`).

### RC-6 [CRITICAL — SAFETY INVARIANT BREAK] Checkpoint `load_state()` Type-Confusion, String-NaN Acceptance & Non-Atomic Partial State Corruption
- **Probes:** `RT_TAMPER_04`, `RT_POISON_04`.
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:516, 524-535`.
- **Root Cause:**
  - Line 516: `obj["version"] != CHECKPOINT_VERSION` accepts `"version": true` (`True == 1` in Python).
  - Lines 531–534: `float(s["pid_integral"])`, `float(s["pid_prev_err"])`, `bool(s["frozen"])`, and `int(s["quarantined_adapt"])` lack strict `type(...)` and `math.isfinite(...)` checks:
    - Accepts booleans (`pid_integral: true`, `quarantined_adapt: true`) and turns string `"frozen": "false"` into `True`.
    - Accepts signed JSON strings `"nan"` and `"inf"`, silently clamping `float("nan")` to `0.20` (`min(0.20, nan)` evaluates to `0.20` in Python) instead of failing closed!
  - **Non-Atomic Mutation (lines 529–534):** `self._q_m1` is mutated on line 530 *before* lines 531–534 unpack the remaining keys. A signed checkpoint missing `"pid_integral"` raises an unhandled `KeyError` (instead of `ValueError`) while **leaving `self._q_m1` mutated (`0.35 -> 0.399`)**!

### RC-7 [HIGH] Conformal PID Sub-Quarantine Ceiling Poisoning, e-Boost Quarantine Bypass & Benign Floor Collapse
- **Probes:** `RT_POISON_01`, `RT_POISON_02`, `RT_POISON_03`, `RT_POISON_06`.
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:357-373`.
- **Root Cause:**
  - Line 362 quarantines only `raw_prob >= self._anchor_m1 + 0.05` (`0.40`), ignoring `eff_score` and allowing `raw_prob in [0.35, 0.399]` to slam `q_m1` to the `+0.05` ceiling (`0.40000`) in 25 ticks with **`quarantined_adapt = 0`** (`RT_POISON_01` & `RT_POISON_06`, where `raw=0.3947, eff=0.4284, quar=0`), blinding M1 for `[0.35, 0.399]` threats.
  - Line 366 sets `err = -0.01` on every unskipped benign tick, causing 120 normal active browser ticks (`allow_adapt=True, is_benign_hint=True`) to collapse `q_m1` all the way to the **`0.31000` floor** (`RT_POISON_02`), inflating false positives.

### RC-8 [HIGH] `ImmuneEngine.assess_telemetry()` Threshold Split-Brain & `thaw_incident()` Permanent Freeze Leak
- **Probes:** `RT_TAMPER_09`.
- **Location:** `HearthAV/src/immune/hearth_immune.py:794, 936, 950, 1205`.
- **Root Cause:**
  - `assess_telemetry()` uses `ml_sentinel`'s adaptive threshold (`q_m1` in `[0.31, 0.40]`), calls `self.ml_sentinel.freeze_calibration()` at line 794, and hands `ThreatSignal(score=assessment.score)` to `handle_signal()`, which **hardcodes `0.35` and `0.70`** at lines 936 & 950. At `q_m1=0.31, score=0.3456`, ML recommends `M1` and freezes itself while `ImmuneEngine` returns `ALLOWED_M0`.
  - `thaw_incident()` (line 1205) resets `self._baseline_learning_frozen = False` but **never unfreezes `self.ml_sentinel._frozen`**, leaving ML calibration permanently frozen after any thaw or M0 split-brain!

### RC-9 [HIGH] 128-Char `lineage_id` Prefix Collision & Unbounded Echo
- **Probes:** `RT_TAMPER_10`, `RT_DOS_06`.
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:279, 292, 399, 438`.
- **Root Cause:** `key = str(lineage_id or "default")[:128]` truncates long Linux systemd/cgroup lineage identifiers to their first 128 chars, collapsing distinct sibling processes into a single `_LineageState` slot (`RT_TAMPER_10`: benign sibling inherited attacker `e_val=232.43, score=1.0000` M2 freeze!). Conversely, lines 399 and 438 emit untruncated `str(lineage_id)`, echoing a 1 MiB string (`1,000,014` bytes) into every `TelemetryAssessment` (`RT_DOS_06`).

### RC-10 [HIGH] Delta-LIF Wakeup-Storm (`l1=0.095`) & Deep-Eco (`dt=35s`) Skip Collapse
- **Probes:** `RT_DOS_01`, `RT_DOS_04`.
- **Location:** `HearthAV/src/immune/hearth_immune_ml.py:317-328`.
- **Root Cause:** Minor benign `read_delta` jitter of `l1=0.095` collapses `wakeup_skip_pct` to **0.00%** (`RT_DOS_01`). Worse, `dt_f <= 30.0` (line 326) forces **0.00% skip** on a bit-identical idle daemon when polled at `dt = 35s` (`RT_DOS_04`), burning 100% neural compute during deep battery-saving polling intervals.

---

## 4. Controls Verified Working (Positive Findings)

1. **Core `ImmuneEngine` Safety Boundaries Held (`RT_TAMPER_07`, `RT_TAMPER_08`):** Uncorroborated ML `score=1.0` strictly capped at `M2` (`FROZEN_M2`, never autonomous `M3`); `E_sys` PID 1 strictly returned `ALLOWED_M0 / esys_blocked` even with `corroborated=True, canary_tripped=True`.
2. **Checkpoint Filesystem & Anchor Protections Held (`RT_TAMPER_01..03, 05, 06`):** `O_NOFOLLOW` symlink rejection, `st_nlink != 1` hardlink rejection, `0644` mode rejection, `anchor_sha256` mismatch rejection, out-of-bounds `q_m1` rejection, and raw JSON `NaN` rejection all failed closed properly.
3. **Tail Latency & Feature-Vector Sanitization Held (`RT_DOS_02, 03, 05`, `RT_POISON_04` features):** Pure-Python `p99` stayed `41.1–60.7 us` (`<< 500 us` SLA) even on 100,000-element feature lists, 3,000-PID churn, and alternating `NaN`/`Inf`/`dt` stiffness stress; hidden state stayed bounded (`|h| <= 1.0`); `sanitize_telemetry()` properly blocked boolean-as-int in feature vectors.

---

## 5. Required Remediation Checklist (Before Re-Audit)

1. **Eliminate Benign-Padding Negative-Weight Shortcuts & Expand Benign Training Coverage:** Constrain or regularize monotonic/non-negative risk interactions (or train with adversarial benign-padded threats + all 12 unseen realistic benign workflows: `git push`, `gpg -c`, `docker/podman`, `flatpak/apt`, `pytest`, `ssh-agent`, `borg/timeshift`, `venv/pip`, `vscode`) so high `threads`/`read_delta`/`JIT` can never mask active ransomware/cred/persistence, and single benign actions do not freeze developer tools.
2. **Fix Temporal Persistence & e-Process Mathematics:** Add long-timescale slow-memory channels (`tau_slow` / taint latches for Stage 1 events surviving `dt=600s+`), fix `bet` so `bet > 1.0` activates below `M1` (e.g., `raw_prob > 0.22`) for genuine low-and-slow detection, slow down `e_val` decay on idle ticks, and stop decaying active sub-threshold `h` during Delta-LIF skips.
3. **Risk-Priority LRU Eviction & Hash-Normalized Lineage Keys:** Never evict lineages with elevated `e_val > 1.2` or `last_score >= 0.14` in favor of cold decoys; hash lineage IDs `> 96` chars with SHA-256 suffix instead of `[:128]` truncation, and bound emitted `TelemetryAssessment.lineage_id`.
4. **Harden `load_state()` Atomicity & Strict Typing:** Validate every field with exact `type(...)` checks (`int` excluding `bool`, finite `float` excluding `bool`/`str`, exact `bool` for `frozen`), validate the full schema into local variables BEFORE acquiring `self._lock` and mutating state, and raise `ValueError` uniformly.
5. **Fix Conformal PID Drift & `ImmuneEngine` Integration:** Quarantine on `max(raw_prob, eff_score) >= anchor_m1` (or require explicit clean-batch verification), remove negative drift collapse on 0%-FP streams, pass `assessment.threshold_m1` / `threshold_m2` (or `recommended_level`) into `handle_signal()` instead of hardcoded `0.35`/`0.70`, and unfreeze `ml_sentinel` inside `thaw_incident()` (and don't pre-freeze before `esys_blocked` / `ALLOWED_M0`).
6. **Fix Delta-LIF Deep-Eco & Benign-Jitter Skipping:** Do not disable skipping for bit-identical idle ticks when `dt_f > 30.0`, and weight `l1` by threat sensitivity rather than raw unweighted `read_delta` jitter.
