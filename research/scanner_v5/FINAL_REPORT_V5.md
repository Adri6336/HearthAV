# HearthAV Custom Scanner v5 (Session 3) — Final Scientific Research Report

- **Program:** HearthAV Custom Static Scanner Detection, Reliability, Latency, Explanation Context & Rust Parity R&D (**Strictly Excluding ClamAV**)
- **Research Branch:** `research/scanner-v5` (branched from `main` @ `ee6bde2`; **`main` untouched**)
- **Date:** 2026-12-25
- **Scope:** Strictly HearthAV custom code — Python static scanner (`HearthAV/src/scanning/`), finding classification/audit/guidance (`HearthAV/src/audit_policy/`, `HearthAV/src/desktop_ui/`), and Rust zero-unsafe scanner (`HearthAV/core/crates/hearth-probe/`, `HearthAV/core/bins/hearth-scan-worker/`). **Zero ClamAV (`libclamav`, `hearth-engine`, `FreshClam`, `DailyEngine`, `DailyPatternEngine`) code or signatures were invoked or evaluated.**
- **Formal Research Paper:** [`research/papers/2026-12-25_HEARTHAV_CUSTOM_SCANNER_V5_RESEARCH_PAPER.md`](../papers/2026-12-25_HEARTHAV_CUSTOM_SCANNER_V5_RESEARCH_PAPER.md)
- **Metrics Specification:** [`DEFENSE_METRICS_SPEC.md`](DEFENSE_METRICS_SPEC.md)
- **Live Chronological Lab Notebook:** [`LAB_NOTEBOOK.md`](LAB_NOTEBOOK.md)
- **Final Independent Red-Team Disposition:** **UNCONDITIONAL `ACCEPT`** across **603 / 603 unique synthetic cases** (`481` internal corpus + `90` H7 wargame + `20` H9 Law 5 unseen + `12` H11/H11b Law 5 final sign-off), plus **200 real KVM Ubuntu OS files** and **112 real Ubuntu Mozilla CA certificates** (`915` total evaluated targets, `0` crashes, `0` Rust panics, `0` hangs `> 250 ms`).

---

## 1. Executive Summary — Baseline vs. Final Verified Progression

All measurements below were captured inside HearthAV's air-gapped hardware KVM guest (`hearthav-kvm-testvm:v1`, `Linux 6.8.0-163-generic`, `Python 3.12.3`, Landlock ABI v4, `-nic none`) and offline Rust container (`hearthav-lab:phase3`, `rustc 1.95.0`, `--network none`, unprivileged `uid:gid`).

| Metric / Indicator | Target Gate | `S3_C0_BASELINE` (Unmodified) | `S3_C2_UNIFIED_PY_RS` (Pre-RedTeam) | `S3_C5_FINAL_VERIFIED` (`H11b`, Post-RedTeam) | Delta (`C0 -> Final`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Overall v5 Composite Score** | `>= 98.0%` | `75.68%` | `100.00%` | **`100.00%`** | **`+24.32 pp`** |
| **1. Threat Detection Recall (`DTR`)** | `>= 98.0%` | `74.00%` (`74/100`) | `100.00%` (`100/100`) | **`100.00%`** (`100/100`) | **`+26.00 pp`** |
| **2a. Minimal-Pair Benign-Twin FPR** | `<= 1.0%` | `5.00%` (`3/60`) | `0.00%` (`0/60`) | **`0.00%`** (`0/60`) | **`-5.00 pp`** |
| **2b. Real-OS KVM Guest Sweep FPR** | `<= 0.5%` | `0.50%` (`1/200`) | `0.00%` (`0/200`) | **`0.00%`** (`0/200`) | **`-0.50 pp`** |
| **3. Description & Context Fidelity (`DCFI`)** | `>= 98.0%` | `25.71%` (`9/35`) | `100.00%` (`35/35`) | **`100.00%`** (`35/35`) | **`+74.29 pp`** |
| **4. Pipeline Reliability & Coverage (`PRCF`)** | `>= 99.0%` | `46.67%` (`14/30`) | `100.00%` (`30/30`) | **`100.00%`** (`30/30`) | **`+53.33 pp`** |
| **5. Metamorphic Invariance (`MOIR`)** | `>= 96.0%` | `66.67%` (`8/12`) | `100.00%` (`12/12`, `60/60`) | **`100.00%`** (`12/12`, `60/60`) | **`+33.33 pp`** |
| **6. Fuzz Resilience (`FRLA`, 200 cases)** | `= 100.0%` | `99.50%` (`199/200`, 1 hang `268.9 ms`) | `100.00%` (`200/200`) | **`100.00%`** (`200/200`, `0` crash/hang) | **`+0.50 pp`** |
| **6b. KVM `inspect_static` p99 Latency** | `<= 40.0 ms` | `175.41 ms` | `35.72 ms` | **`37.99 ms`** (`hp_p99 = 26.97 ms`) | **`4.62x faster`** |
| **7. Python ↔ Rust Parity (`PYRS`, 186 shared)** | `>= 95.0%` | `98.39%` (`183/186`) | `100.00%` (`186/186`) | **`100.00%`** (`186/186`, `0` panics) | **`+1.61 pp`** |
| **8. Real Ubuntu Mozilla CA Certs (Rust)** | `0` FPs | `1` FP (Telia CA) | `0 / 112` (`0.0%`) | **`0 / 112`** (`0.0%`, `0` panics) | **Clean** |

### Independent Read-Only Red-Team Law 5 Progression (Zero `HearthAV/` Edits by Auditors)

| Adversarial Audit Round | SHA-256 Disjointness | Pre-Fix Verdict & Measured Score | Post-Remediation Score (`H11b`) |
| :--- | :---: | :--- | :--- |
| **H7 — Red-Team Wargame (90 probes)** ([Report](redteam/REDTEAM_AUDIT_REPORT_V5.md)) | `0 / 481` vs corpus | **`REJECT`** — Suite A `18.75%` (`6/32`), Suite B FPR `58.33%` (`14/24`), Suite C `68.42%` (`13/19`), Suite D `100%`, Suite E `94.44%` (`85/90`) | **`ACCEPT` — `90 / 90` (`100.0%`)**, `0` diffs, `0` panics |
| **H9 — Law 5 Generalization Round 1 (20 unseen probes)** ([Report](redteam/REDTEAM_GENERALIZATION_AUDIT_V5.md)) | `0 / 571` vs corpus + H7 | **`REJECT`** — 10/14 RC classes generalized (`Rust 10/10`, `PyHP 9/10`), caught 5 surgical residuals (`GEN_02`, `GEN_13`, `GEN_14`, `GEN_15`, `GEN_19`) | **`ACCEPT` — `20 / 20` (`100.0%`)**, `0` diffs, `0` panics |
| **H11 — Law 5 Final Sign-Off Round 2 (10 unseen probes)** ([Report](redteam/REDTEAM_FINAL_SIGNOFF_V5.md)) | `0 / 591` vs corpus + H7 + H9 | **`REVISE`** — `9/10` passed (`0%` FPR, `100%` context/stress), caught 1 `Path(<expr>)` mirror gap (`GEN_24`) | **`ACCEPT` — `10 / 10` (`100.0%`)**, `0` diffs, `0` panics |
| **H11b Addendum — Post-Fix Unseen Confirmation (`GEN_31`–`GEN_32`)** ([Report](redteam/REDTEAM_FINAL_SIGNOFF_V5.md)) | `0 / 601` vs all prior | **UNCONDITIONAL `ACCEPT` — `12 / 12` (`100.0%`)** (`GEN_21`–`GEN_32` across PyHP, Static & Rust) | **`603 / 603` (`100.00%`) Cumulative Verified** |

---

## 2. Complete Hypothesis Ledger & Revertibility Map (`H1`–`H11b`)

Every engineering stream was developed on an isolated branch and merged via `--no-ff` so any individual subsystem or remediation wave can be audited or cleanly reverted via `git revert -m 1 <merge-sha>`.

| ID | Cycle | Verdict | Owner / Stream | Feature Commit | `--no-ff` Merge / Branch Commit | Key Technical Outcome |
| :---: | :--- | :---: | :--- | :---: | :---: | :--- |
| **C0** | `S3_C0_BASELINE` | **MEASURED** | Corpus Scientist | `250aa39` | `0daa892` | Built 481-case corpus & KVM/Rust runner; measured unmodified `75.68%` baseline |
| **H5** | `S3_C1_EXPLAIN` | **ACCEPTED** | Stream C (Explain/UX) | `6177ee9` | `99ee219` | Created Layer-1 `hearthprobe_explain.py` (provenance, blast-radius, MITRE, guidance); 11 granular `probe.*` + 5 `coverage.*` rules; `DCFI 25.71% -> 88.57%` |
| **H1** | `S3_C1_PIPE` | **REVISED** | Stream A (Pipeline) | `367310b` | `d7adcc6` | `ARCHIVE_BUDGET = 4 MiB`, anti-short-circuit fusion, O(n) `_has_agent_comment()`, contextual coverage limits; `PRCF 46.67% -> 86.67%` (superseded on p99/DCFI by `H1b`) |
| **H2** | `S3_C1_PIPE` | **ACCEPTED** | Stream A (Pipeline) | `0e3be72` | `d7adcc6` | Language-aware comment stripping, Markdown prose guard, dynamic `subprocess` tightening; `Twin FPR 5.0% -> 0%` |
| **H3** | `S3_C1_PROBE` | **ACCEPTED** | Stream B (Deep Engine) | `73c68b2` | `f772f69` | `MAX_CONTAINER_STREAM_BYTES = 4 MiB` / `8 MiB` total, O(n) HTML comments (`FRLA_103` `268.9 -> 8.6 ms`), binary fast-skip, ASN.1 PEM cert exclusion (`0/200` OS FP), container display sanitization |
| **H4** | `S3_C1_PROBE` | **ACCEPTED** | Stream B (Deep Engine) | `d8a8ee8` | `f772f69` | Multi-language droppers, ransomware/wipers, fileless/rootkits, DNS SSH exfil, PAM/Git/APT/MCP hooks, RISC-V64 (`EM_RISCV=243`) `ecall` slicer, Stage 4B ML calibration (`DTR 100%`, `MOIR 100%`) |
| **H1b** | `S3_C1B_H1B` | **ACCEPTED** | Coordinator | `bd8504b` | `bd8504b` | Corroborated 2-family archive cred+payload (`DCFI 100%`), `memchr` ACG charset gating, bounded comment stripping, wrapped-B64 pre-check, literal secret pre-filters (`static_p99 175.41 -> 32.91 ms`) |
| **H6** | `S3_C2_UNIFIED` | **ACCEPTED** | Stream D (Rust Parity) | `2498065` | `47fb67b` | Closed all 32 Python↔Rust divergences in `hearth-probe` (`PYRS 82.80% -> 100.00%`, `186/186`, `0` panics, `0` clippy/rustdoc warnings) |
| **H7** | `S3_C3_REDTEAM` | **REJECTED** | Red-Team Reviewer | `87314ef` | `ab81097` | Independent read-only 90-probe wargame (`0/481` overlap) exposed 14 systemic root-cause classes (`RC-A1..A7`, `RC-B1..B3`, `RC-C1..C3`, `RC-E1`) |
| **H8a** | `S3_C4_BLUE` | **ACCEPTED** | Blue-Team Python | `0a2df6a` | `9e142d7` | Structural remediation of all 13 Python/context root-cause classes (`Suite A 100%`, `Suite B 0% FP`, `Suite C 100%`, `static_p99 = 38.30 ms`) |
| **H8b** | `S3_C4_BLUE` | **ACCEPTED** | Blue-Team Rust | `cd2f06e` | `d9785e8` | Structural remediation of all Rust-side root causes + 6 parity diffs (`Suite A 32/32`, `Suite B 0/24 FP`, `Suite E 90/90`, RV64GC 16/32-bit slicer, `0` panics) |
| **H9** | `S3_C5_GEN1` | **REJECTED** | Red-Team Gen Auditor | `064768d` | `ab83197` | Law 5 audit (20 brand-new unseen probes, `0/571` overlap): 10/14 RC classes generalized cleanly; isolated 5 surgical edge defects |
| **H10** | `S3_C5_H10` | **ACCEPTED** | Coordinator | `53e75db` | `53e75db` | Closed all 5 H9 residuals across Python & Rust (`481/481 + 90/90 + 20/20 = 100%`, `static_p99 = 36.68 ms`) |
| **H11** | `S3_C5_GEN2` | **REVISED** | Red-Team Final Auditor | `8806aff` | `111b1ee` | Law 5 sign-off (10 unseen probes, `0/591` overlap): `9/10` passed; caught `Path(<expr>)` mirror omission on `GEN_24` |
| **H11b** | `S3_C5_FINAL` | **ACCEPTED** | Coordinator + Final Audit | `341ad12` / `7cf111e` | `e322e4f` | Mirrored `Path(<expr>)` & cross-API `open(<expr>)` in-place tracking across Python & Rust Stage 2; Independent Red-Team confirmed **UNCONDITIONAL `ACCEPT`** (`12/12` `GEN_21`–`GEN_32`, `603/603` total) |

---

## 3. Production Architecture & Regression Gate Summary

- **New Layer-1 Production Module:** [`HearthAV/src/scanning/hearthprobe_explain.py`](../../HearthAV/src/scanning/hearthprobe_explain.py) (`1,360 LOC`), registered across `subsystems.json`, `guard.py` (`SOURCES` & `SHELL_MODULES`), `recovery.py` (`RUNTIME`), and pre-imported in `hearthshell_sandbox_worker.py` prior to Phase-2 Landlock/seccomp lockdown.
- **Documentation & Modularity Ratchets (`python3 HearthAV/tools/gen_docs.py --check`):** **EXIT 0** — 0 drift, 0 import cycles, 141 Python modules / 24 Rust workspace members / 27 systemd units classified, 3,106 local markdown links verified (0 broken), every Python module `<= 2,000 LOC` (`scanner.py` `1,920 LOC`, `hearthprobe_binary_elf.py` `1,802 LOC`), every function `< 300 LOC`, every Rust file `<= 2,500 LOC`.
- **Python Unit & Integration Suites:** **`1,585 / 1,585` PASS (`0` failures, `0` errors)** across `tests/scanning` (`200`), `tests/docs` (`31`), `tests/setup` (`309`), `tests/desktop_ui` (`159`), `tests/hearthshell` (`263`), `tests/monitoring` (`525`), `tests/offline_rescue/test_offline_parallel.py` + `tests/audit_policy/{test_audit,test_investigation,test_security,test_hardening}.py` (`98`). *(Note: `tests/audit_policy/test_decisions.py::test_real_manual_safe_round_trip` is an unrelated pre-existing host FreshClam DB clock-age check outside custom scanner scope.)*
- **Rust Workspace Safety & Verification (`hearthav-lab:phase3`, `--network none`, unprivileged):**
  - `#![forbid(unsafe_code)]` and `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]` preserved.
  - `cargo test -p hearth-probe -p hearth-scan-worker --locked --offline`: **42 / 42 PASS** (`28` `hearth-probe` + `13` `hearth-scan-worker` unit + `1` `gate.rs`).
  - `cargo clippy -p hearth-probe --all-targets --locked --offline -- -D warnings`: **0 warnings**.
  - `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked --offline`: **0 warnings across all 24 workspace crates**.

---

## 4. Honest Operational Scope & Scientific Caveats

A `100.00%` score across `603` synthetic adversarial cases, `200` real Ubuntu OS files, and `112` Mozilla CA certificates demonstrates **high structural generalization, zero crashes/panics, bounded tail latency, low false-positive rates on realistic developer/sysadmin idioms, and 100% Python↔Rust parity across our tested Linux threat taxonomy** — it is **NOT** a claim of 100% detection against arbitrary novel wild zero-day malware or arbitrary packed/encrypted native binaries. Static analysis remains inherently complementary to runtime confinement (`HearthShell` / Landlock / seccomp), eBPF telemetry (`HearthWall` / `hearth-fusion`), and offline rescue verification (`HearthBoot`).
