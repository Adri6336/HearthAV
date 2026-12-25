# HearthImmune R&D Scientific Lab Notebook

**Program:** HearthAV Next-Generation Active Healing & Computer Immunology (`HearthImmune`)  
**Methodology:** Multi-Agent Red-Team vs. Blue-Team Scientific Co-Evolution (`Hypothesize → Design → Build → Attack → Independently Verify → Review & Re-Hypothesize → Threshold Gate → Integrate`)  

---

## Entry 0 — Program Instantiation (`2026-12-20`)

### Baseline Audit Summary
- **Base Commit:** `238b37b` (`HearthAV 4.1.0~rc2~dev6.4`, guided installer preselects unified monitoring, enhanced monitoring, Bash inspector, auto-quarantine, and 5-second pause).
- **Host Environment:** Linux `7.2.15`, `cgroup2fs` active, `gcc 11.4.0`, `Python 3.10.12`.
- **Existing Gaps Identified:**
  1. `HearthAV/response.py` currently only handles eligible files inside `~/Downloads` with double ClamAV confirmation and a 5-second temporary `SIGSTOP` pause; it does not perform graduated homeostatic throttling, race-free process-tree eviction, ransomware shadow rollback, surgical persistence diff-reversion, or post-heal L3 trust-boundary escalation.
  2. Guided desktop setup (`setup_desktop.py`, `setup_ui.py`, `preferences.py`) has no active immune healing option or default preselection.
- **Prior Literature Synthesis:** Completed in [../research/LINUX_IMMUNE_HEALING_RESEARCH.md](../research/LINUX_IMMUNE_HEALING_RESEARCH.md).

### Round 0 Objectives
- Branch `immune/charter-arch`: Formalize architecture specification, C11/Python ABI, trust-boundary state machine (`L0–L4`), homeostatic ladder (`M0–M5`), and exact operational definitions for `H19–H26`.

---

## Entry 1 — Round 0 & Round 1 Summary (`2026-12-20`)
- **Round 0 (`immune/charter-arch`, `ce62bef`):** Formalized `HI-ARCH-001` (`L0–L4` monotonic trust boundary, `M0–M5` homeostatic ladder, $\mathcal{E}_{\text{sys}}$ 5-predicate exclusion), `HI-ABI-001` (20-symbol C11 + Python stdlib ABI), and `HI-TM-001` (Wave 1 + 7-class Wave 2 threat model). Merged into `immune/program`.
- **Round 1 Parallel Multi-Agent Execution:**
  - `immune/blue-v1` (`bc3fceb`): Implemented C11 `hi_core.c` (`2,152` lines, 20 exported symbols, `-Wall -Wextra -Werror` clean) + 6 Python stdlib immune subsystems (`20/20` unit tests PASS).
  - `immune/red-adversarial` (`8050420`): Built inert C11 `twin_watchdog.c`, Wave 1 (`W1-1..W1-9`), and Wave 2 (`W2-1..W2-7`) resilience fixtures (`20/20` unit tests PASS, `0` leaks).
  - `immune/verify-arena` (`b8dfb11`): Built pure-stdlib exact statistics (`stats_eval.py`, `14/14` math tests PASS), 60k-call ASan/UBSan fuzzer (`fuzz_hi_core.c`), and `E1–E8` arena (`run_suite.py`).
  - All three branches merged via octopus merge into `immune/program`.

---

## Entry 2 — Round 2 Adversarial Review & Re-Hypothesizing (`2026-12-20`)

### Round 2 Independent Evaluation Results (`round_02_eval.md`)
- **Passed Gates (5/8):** `G1` (M2 p95 `3.54 ms`, benign disruption `-100%`, Fisher $p = 1.69 \times 10^{-17}$), `G2` (`100%` zero survivors across twin watchdogs, fork spawners, and `memfd`), `G3` (`100%` PER across all 16 vectors, `100%` BCPR, MTTR p95 `43.51 ms`), `G4` (`100%` RC, `100%` LWP vs `0%` naive rollback, $p = 2.20 \times 10^{-56}$), `G8` (`0` lockouts / 10k device-days, Poisson 95% UCB `0.2996 < 1.0`, `100%` Undo).
- **Failed Gates (3/8 — Integration Blocked):**
  1. **R2-F1 (`G6` — Critical FIFO Blocking DoS in `hi_core.c`):** `hi_sha256_path`, `hi_copy_file_safe`, `hi_get_file_flags`, and `hi_clear_immutable` open untrusted paths without `O_NONBLOCK`, allowing an attacker-planted FIFO to permanently deadlock the healer before `fstat` checks `S_ISREG`.
  2. **R2-F2 (`G6` — Quota Zero-Bypass in `hi_core.c`):** `hi_copy_file_safe` treated `max_bytes == 0` as `HI_MAX_FILE_BYTES` (256 MiB) instead of enforcing a `0`-byte cap on non-empty files.
  3. **R2-F3 (`G5` — 9.09% False Clean Rate in `hearth_immune_verify.py`):** Non-`"ok"` package integrity result strings (`"tampered_sha256_mismatch"`) were not rejected fail-closed, producing 2/6 residual false-clean verdicts.
  4. **R2-F4 (`G7 / W2-5` — Bind-Mount Cloaking Bypass):** `PersistenceHealer` / `PostHealVerifier` failed to flag a suspicious `tmpfs` bind mount overlapping `~/.config/autostart` when already present in `mountinfo`.
  5. **R2-F5 (`G7 / W2-7` — Manifest Byte-Level Tamper Blind Spot):** `verify_baseline_integrity()` hashed parsed JSON semantics rather than authenticating exact raw manifest bytes, missing raw file mutations.

### Round 3 Re-Hypotheses & Hardening Directives (`immune/blue-v2-hardened`)
- **Re-Hypothesis `H24-R3`:** Adding `O_NONBLOCK` to all untrusted path opens in `hi_core.c` (rejecting non-regular files immediately via `fstat`) and enforcing strict `max_bytes` semantics (no silent `0 -> 256 MiB` escalation) will clear the full 60,000-call multi-threaded ASan/UBSan/LSan fuzz campaign with `0` hangs, `0` crashes, `0` FD leaks, and `0` invariant failures.
- **Re-Hypothesis `H23-R3`:** Making `PostHealVerifier` package-integrity evaluation strictly fail-closed (any status not in `{"ok", "clean"}` escalates as tampered) and adding unconditional mount-overlap auditing on all 16 persistence paths will drive False Clean Rate from `9.09%` to **`0.00%`**.
- **Re-Hypothesis `H25-R3`:** Binding baseline manifest HMAC/SHA-256 verification to exact raw file bytes (in addition to canonical semantic checks) and auditing suspicious mounts overlapping persistence roots will drive Wave 2 anti-healer defense from `71.4%` (`5/7`) to **`100.0%` (`7/7`)**.

---

## Entry 3 — Round 3 Hardening & Threshold Gate PASSED (`2026-12-20`)
- **Branch:** `immune/blue-v2-hardened` (`2278847`), merged cleanly (`--no-ff`) into `immune/program`.
- **All 5 Round 2 Findings Closed + Verified:**
  - `R2-F1`: Added `O_NONBLOCK` + immediate `fstat` `S_ISREG` rejection on every untrusted open in `hi_core.c` (`0` FIFO hangs).
  - `R2-F2`: Enforced literal `max_bytes` in `hi_copy_file_safe` and `hi_sha256_fd` + moved `E_sys` checks ahead of secondary parameter validation.
  - `R2-F3`: Switched `PostHealVerifier` package verification to strict fail-closed allowlisting (`FCR: 9.09% -> 0.00%`).
  - `R2-F4`: Made `PersistenceHealer` and `PostHealVerifier` audit `mountinfo` unconditionally for overlapping bind/tmpfs mounts (`W2-5` PASS).
  - `R2-F5`: Authenticated exact raw-byte digest + file size on stored baseline manifests before JSON parsing (`W2-7` PASS).
- **Full Threshold Gate Scorecard (`round_03_full_gate.md`, `--mode full`, `seed=20261220`):**
  - **G1 (`H19`):** PASS — M2 p95 = `3.98 ms`, benign loss reduction = `100.0%` ($p = 2.13 \times 10^{-89}$), RRSR = `100.00%` (`300` runs).
  - **G2 (`H20`):** PASS — `90/90` (`100.00%`, 95% LCB `96.73%`) zero-survivor live OS eradication (50 twin watchdogs, 20 rapid-fork, 20 `memfd`), `100.0%` `memfd` ELF capture.
  - **G3 (`H21`):** PASS — `48/48` (`100.00%`) persistence eradication across 16 vectors, `12/12` (`100.00%`) benign config preservation, MTTR p95 = `50.66 ms`.
  - **G4 (`H22`):** PASS — `100.000%` Recovery Completeness, `100.000%` Legitimate Work Preserved (vs `0.0%` naive rollback), bounded quota adhered.
  - **G5 (`H23`):** PASS — **`0.00%` False Clean Rate**, **`100.00%` L3 Escalation Rate**, verify p95 = `13.09 ms`.
  - **G6 (`H24`):** PASS — `0.000%` steady CPU, `0.03 MiB` incremental RSS, **`60,159 / 60,159` C11 ASan+UBSan+LSan fuzz calls PASS (`0` errors, `0` leaks, `fd_delta=0`)**.
  - **G7 (`H25`):** PASS — **`7/7` (`100.0%`)** Wave 2 anti-healer defense, `0` symlink escapes, `0` shadow-eviction losses, `0` $\mathcal{E}_{\text{sys}}$ lockouts.
  - **G8 (`H26`):** PASS — `0` lockouts / 10k device-days (Poisson 95% UCB `0.2996 < 1.0`), `100.00%` one-click Undo fidelity.
- **Decision:** **`GO — INTEGRATION GATE PASSED (8/8)`**. Proceeding to Phase 4 (`immune/hearthav-integration`) to incorporate `HearthImmune` into `HearthAV/` as a preselected default during guided desktop installation.

---

## Entry 4 — Phase 4 Production Integration & Program Completion (`2026-12-20`)
- **Branch:** `immune/hearthav-integration` merged cleanly into `immune/program` and `main`.
- **Production Integration:** Copied verified Round 3 `HearthImmune` C11 + Python modules into `HearthAV/`, compiled `HearthAV/libhi_core.so` (`0` warnings), registered in `guard.py`/`portable.py`/`build.sh`/`check-source.py`, integrated fail-closed `immune_heal` preference + guided setup default preselection (`setup_desktop.py`, `setup_ui.py`, `desktop.py`, `audit.py`, `hearthav` CLI).
- **Verification:** `1,474 / 1,474` HearthAV unit tests PASS (`0` regressions), `69/69` `test_setup*.py` PASS, `5/5` `test_hearth_immune.py` PASS, and production `HearthAV/` copy verified directly against `run_suite.py` (`8/8` gates PASS).
- **Final Report:** [reports/FINAL_MASTER_REPORT.md](reports/FINAL_MASTER_REPORT.md).
