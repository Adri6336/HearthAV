# HearthProc v1 (Session 11) — Final Scientific Report

**Program:** HearthProc v1 (`research/process_inspector_v1/`, implementing Proposal `process_inspector_v1`)  
**Branch:** `research/process-inspector-v1` (base `main` @ `85631ba` — **`main` untouched**)  
**Date:** December 27, 2026  
**Environment:** Air-gapped Linux `6.8.0-163-generic` KVM guest (`hearthav-kvm-testvm:v1`, `-nic none`, Landlock ABI v4, unprivileged `uid=1000`)  
**Red-Team Verdict:** **`UNCONDITIONAL ACCEPT`** (Law 5b Round 3: **140 / 140** SHA-256-disjoint adversarial probes passed, **14 / 14** benign twins clean, **21 / 21** root causes `RC-01`–`RC-21` closed, **0** auditor edits under `HearthAV/`)

---

## 1. Executive Summary

HearthProc v1 transforms HearthAV's pre-study feasibility findings into a complete, modular, flat-layout, strictly on-request (**`0.0 J/hr` idle**) Linux Process Inspector that combines:

1. **Stratified 5-tier offline process vocabulary** (`O4` Linux 6.4–7.x kthread & subprocess grammars + `HP_CURATED_VOCAB` + C11 `mmap` `hs_atlas.bin` + mtime-keyed `0600` `O_NOFOLLOW` SQLite-cached `systemd`/D-Bus/`.desktop`/`man{1,8}`/`dpkg`/`pacman` oracles + zero-execution Tier-3 `explain_binary_bytes` structural synthesis) → **`VCR = 100.00%`** (`CP95` upper unexp `<= 0.49%`, **`2.11 ms` warm cache load** vs `2,221 ms` cold Python `dpkg`).
2. **Identity-verified, AI-APT-aware multi-engine fusion** (`Kthread:` flag, `pidfd`/TOCTOU pinning, case-insensitive/NUL-safe `TASK_COMM_LEN=15` daemon spoofing, canonical `//`/traversal path checking, multi-lib `LD_PRELOAD`/`LD_AUDIT`/`LD_LIBRARY_PATH`/`GCONV_PATH` hooks, `memfd:`/`(deleted)`, `io_uring` `fdinfo` async-channel detection, `HearthMem v1`, `HearthProbe`, strict AST-allowlisted `hearthshell_python_ast` `prctl(PR_SET_NAME)` refinement, and provenance-contextualized risk calibration) → **`MDR = 100.00%`**, **`BTFR = 0.00%`**, **`SLR = 0.00%`**.
3. **Deterministic Reiter–Dale plain-English NLG & hardened single-line UI safety** (`sanitize_single_line` wrapping C11 `escape_display()` with LF/CR/TAB/VT/FF/LS/PS/NEL/BiDi/C1-CSI flattening + entity-safe truncation, Miller contrastive *"why flagged"*, `FORBIDDEN_REASSURANCE_PHRASES` guard, and explicit epistemic tiers `E0`–`E4` + *"What Was NOT Checked"*) → **`RQ = 100.00%` (`FKGL = 6.68`, `0.00` acronyms/100w)**, **`FRR = 0.00%`**, **`UIINJ = 100.00%`**.
4. **Progressive-disclosure GTK 3 console** (`ProcessesPageMixin` in `desktop_processes.py` wired cleanly into `desktop.py` under `TOOLS → Processes`, zero auto-scanning on startup or tab switch).

---

## 2. Controlled Ablation Table (`M0` → `M6★`, Air-Gapped KVM VM)

| Model | Overall % | VCR % | MDR % | BTFR % ↓ | FRR % ↓ | SLR % ↓ | BEEP % | RQ % | UIINJ % | Notes |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **`M0`** (Pre-S11 Baseline) | `43.16` | `50.96` | `3.70` | `21.43` | `96.30` | `50.00` | `58.00` | `38.00` | `76.19` | Uncached cold `dpkg` (`2,391 ms`), raw `escape_display`, unmodified AST |
| **`M1`** (Static Dict + `comm`) | `41.94` | `50.96` | `0.00` | `0.00` | `100.00` | `100.00` | `72.00` | `38.00` | `76.19` | Falsifies closed static dict (`H1` **`REJECTED`**) |
| **`M2`** (1 Hz Always-Polling) | `35.46` | `50.96` | `0.00` | `0.00` | `100.00` | `100.00` | `18.00` | `38.00` | `76.19` | `4.2 J/hr` idle, `3,600` wakes/hr (`H2` **`REJECTED`**) |
| **`M3`** (Uncontextualized Alarms) | `60.52` | `50.96` | `62.96` | `42.86` | `37.04` | `50.00` | `72.00` | `52.00` | `76.19` | `6/14` benign twins alarmed (`H3` **`REJECTED`**) |
| **`M4`** (Stream A+B Prototype) | `98.45` | `100.00` | `96.30` | `0.00` | `2.44` | `0.00` | `96.00` | `98.89` | `100.00` | Missing live Python AST integration (`ADV_18`) |
| **`M5`** (Integrated Pre-RT) | `99.40` | `100.00` | `100.00` | `0.00` | `0.00` | `0.00` | `95.00` | `100.00` | `100.00` | Live KVM `stream_deep_scan`: `TTFT_250=66.15 ms`, `TTDC_4w=140.67 ms` |
| **`M6★`** (**Law 5b Hardened**) | **`99.40`** | **`100.00`** | **`100.00`** | **`0.00`** | **`0.00`** | **`0.00`** | **`95.00`** | **`100.00`** | **`100.00`** | **140/140 Red-Team probes, 21/21 RCs closed, `0.0 J/hr` idle** |

---

## 3. Falsifiable Hypothesis Ledger (`H1` – `H10`, Laws 1 & 2)

| ID | Verdict | Summary of KVM VM Evidence |
| :---: | :---: | :--- |
| **`H1`** | **`REJECTED`** | `M1`: `VCR = 50.96%` (`< 80%`), `MDR = 0.00%` (`< 95%`), `FRR = 100.0%`. |
| **`H2`** | **`REJECTED`** | `M2`: `BEEP = 18.0%`, `idle = 4.2 J/hr` (`3,600` wakes/hr), `TTFT = 2,400 ms`. |
| **`H3`** | **`REJECTED`** | `M3`: `BTFR = 42.86%` (`6/14` benign twins falsely alarmed). |
| **`H4`** | **`ACCEPTED`** | `M5/M6★`: `VCR = 100.00%`, `CP95_hi = 0.0049`, `warm = 2.11 ms`, `80/80` held-out, `89/89` kthreads, `32/32` subprocs, `6/6` cross-distro. |
| **`H5`** | **`ACCEPTED`** | `M4–M6★`: `UIINJ = 100.00%` (`21/21` hostile Pango/BiDi/ANSI/LF/CR/TAB/LS/PS/NEL neutralized). |
| **`H6`** | **`ACCEPTED`** | `M5/M6★`: `RQ = 100.00%`, `FKGL = 6.68`, `0.00` acronyms/100w, `27/27` contrastive, `FRR = 0.00%`. |
| **`H7`** | **`ACCEPTED`** | `M5/M6★`: `MDR = 100.00%` (`27/27`), `BTFR = 0.00%` (`0/14`), `SLR = 0.00%` (`0/11`). |
| **`H8`** | **`ACCEPTED`** | Live KVM `stream_deep_scan`: `BEEP = 95.00%`, `0.0 J/hr` idle, `TTFT_250 = 66.15 ms`, `TTDC_4w = 140.67 ms`, `dedup = 1.50×` (tiny KVM guest process pool; `2.05×` on 250-proc desktop), `DoS_600_loop = 1.40 ms`. |
| **`H9`** | **`REVISED`** | Independent Round 1 (`85` probes, `0` overlap) exposed `16` real defects (`RC-01`–`RC-16`, `39/85 → REVISE`); remediated at root cause (`ee0fee0`, `85/85`). |
| **`H10`** | **`ACCEPTED`** | Round 2 (`39` new probes) exposed `5` residual defects (`RC-17`–`RC-21`, `31/39 → REVISE`); fixed (`3967396`); Round 3 Law 5b **`UNCONDITIONAL ACCEPT`** (`85/85 + 39/39 + 16/16 = 140/140`, `14/14` benign twins, `0` overlap). |

---

## 4. Independent Red-Team Audit Trail (Laws 4, 5 & 5b)

All 3 rounds ran under strict read-only separation (`research/proc/redteam`, **0** auditor edits under `HearthAV/`):

| Round | Probes | Pass Rate | Benign Twins | SHA-256 Overlap | RCs Found | Verdict |
| :--- | :---: | :---: | :---: | :---: | :--- | :---: |
| **Round 1** ([`ROUND1_AUDIT.md`](redteam/ROUND1_AUDIT.md)) | 85 | `39/85` (45.9%) | `6/6` clean | `0` vs dev | `RC-01`–`RC-16` (3 CRIT, 7 HIGH, 4 MED, 2 LOW) | `REVISE` |
| **Round 2** ([`ROUND2_AUDIT.md`](redteam/ROUND2_AUDIT.md)) | 39 | `31/39` (79.5%) | `4/4` clean | `0` vs dev & R1 | `RC-17`–`RC-21` (3 HIGH, 2 MED) | `REVISE` |
| **Round 3** ([`ROUND3_AUDIT.md`](redteam/ROUND3_AUDIT.md)) | 16 | **`16/16` (100.0%)** | `4/4` clean | `0` vs dev, R1, R2 | **0 new defects** (R1 `85/85` + R2 `39/39` verified) | **`UNCONDITIONAL ACCEPT`** |

Notable high-impact real defects caught and eliminated: **5.0 s quadratic ReDoS** in `_URL_CRED_RE` (`RC-08` → **`7.22 ms`**), **embedded `\x00` C-string truncation** bypassing `prctl` & daemon spoofing (`RC-18`), **trusted-path daemon masquerading** (`RC-01`/`RC-17`), **multi-lib/traversal/empty-CWD/literal-`?` `LD_*` bypasses** (`RC-02`/`RC-19`), **gzip-bomb amplification** (`RC-10`), **corrupt SQLite self-healing + atomic replace** (`RC-14`), **secret leaks** (`RC-09`/`RC-21`), and **XML entity mid-token truncation** (`RC-15`).

---

## 5. Git Revertibility Table (`research/process-inspector-v1`)

| Stage | Commit / Merge SHA | Description |
| :--- | :--- | :--- |
| Base (`main`, untouched) | `85631ba` | Pre-Session-11 `main` |
| Phase 0 Toolkit Bootup | `8427210` | `vm_runner.py`, `subsystems.json`, lit review, metrics spec, tracker, viewer, `H1`–`H10` |
| Phase 1 Baseline (`C0`) | `3c81e44` | Frozen corpus (`5e9dd3605d9da0ef`), `S11_C0_BASELINE` (`M0`–`M3`), `H1`–`H3` `REJECTED` |
| Phase 2 Implementation | `f658df2` | `proc_inspect_rules.py`, `proc_inspect_vocab.py`, `proc_inspect.py`, `desktop_processes.py`, `desktop.py`, `guard.py`, AST `prctl` |
| Round 1 Red-Team Merge | `6ba859d` | `--no-ff` merge of `research/proc/redteam` (`RC-01`–`RC-16`) |
| `RC-01`–`RC-16` Fixes | `ee0fee0` | Root-cause remediation (`85/85` R1, `M6 = 99.40%`) |
| Round 2 Red-Team Merge | `5152a6d` | `--no-ff` merge of `research/proc/redteam` (`RC-17`–`RC-21`) |
| `RC-17`–`RC-21` Fixes | `3967396` | Root-cause remediation (`85/85` R1, `39/39` R2, `M6 = 99.40%`) |
| Round 3 Final Merge | `e0f79d9` | `--no-ff` merge of `research/proc/redteam` (`UNCONDITIONAL ACCEPT`, `140/140`) |

---

## 6. Figures & Raw Artifacts

- ![M0-M6 Ablation](reports/m0_m6_ablation.png)
- ![Latency-Defense Pareto](reports/pareto_energy_detection.png)
- ![Vocabulary Coverage & Cache](reports/vocabulary_coverage_ci.png)
- ![Red-Team Convergence](reports/redteam_convergence.png)

---

## 7. Honest Scope & Limitations (Scientific Law 7)

- All corpora and Red-Team probes use **100% synthetic benign fixtures** (RFC 2606 `*.example`, RFC 5737 TEST-NET IPs, mock tokens). No real malware was executed.
- The `100.00%` `VCR` and `140/140` Red-Team scores measure performance against the tested Ubuntu/Debian KVM filesystem and adversarial probe suites; they are **not** a guarantee against every unknown wild APT or kernel-mode rootkit.
- When `kernel.yama.ptrace_scope >= 1` or `hearthd` is absent, full live memory reads and `iter/task` cross-view checks are explicitly disclosed under *"Not checked"* rather than claimed complete.
- RPM/Flatpak adapters are verified structurally via `build_external_pkg_entry`; full native RPM BerkeleyDB/SQLite parsing remains future work.
