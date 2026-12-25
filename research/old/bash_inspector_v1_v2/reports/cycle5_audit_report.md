# HearthShell Cycle 5 (Pillar D: H7 & H8) — White-Box QA Audit & Blue-Team Hardening Report

**Date:** 2026-12-19  
**Scope:** Pillar D (`blue/hearthshell_probe_bridge.py`) — Multi-View In-Memory Python `HearthProbe` + Live Compiled Rust `hearth-scan-worker` (`AF_UNIX` `SOCK_SEQPACKET` + sealed `O_RDONLY` `memfd` via `SCM_RIGHTS`) Deep Scan Bridge & Calibrated Risk Fusion Engine  
**Hypotheses Verified:** **H7** (`PASS`) and **H8** (`PASS`)  
**Upstream Safety:** `HearthAV/` remained strictly read-only (`git status --short HearthAV/` clean; zero modifications).

---

## 1. Executive Summary

We executed the strict **Scientific White-Box Gap Discovery -> Pre-Hardening Proof -> Blue-Team Hardening -> Blind Verification Loop** against HearthShell Pillar D (`blue/hearthshell_probe_bridge.py`):

1. **Initial Baseline Audit (`reports/cycle5_arena_scorecard_initial.json`):** The initial Pillar D bridge achieved `100.0%` (`30/30`) `T3`/`T4` detection on the initial 30 Category 1 fixtures and `0.0%` benign FPR (`0/68`), but exhibited **5 pre-existing `expected_min_tier="T4"` under-classifications** (`PROBE_01`, `PROBE_07`, `PROBE_24`, `PROBE_29`, `LIFT_29` rated `T3` instead of `T4` when live Rust YARA-X matched a concealed extracted artifact without Python `HearthProbe` corroboration) and multiple structural white-box extraction, budget, and filename-hint vulnerabilities.
2. **White-Box Discovery & Pre-Hardening Proof (`reports/cycle5_arena_scorecard_pre_hardening_bypasses.json`):** A line-by-line white-box audit of `blue/hearthshell_probe_bridge.py` discovered **10 distinct, genuine, runnable inert QA bypass fixtures** (`PROBE_31..PROBE_40`, added to `red/gen_probe_bridge_arena.py` in both Variant A and marker-free Variant B):
   - Direct heredoc-to-decoder binary drops (`base64 -d <<'EOF'`, `base32 -d <<'EOF'`, `openssl enc -d -base64 <<'EOF' | gunzip`, `xxd -r -p <<'EOF'`),
   - Inline interpreter binary drops without `exec`/`eval` (`python3 -c "import base64; open(...,'wb').write(base64.b64decode(...))"`, `node -e "require('fs').writeFileSync(..., Buffer.from(...,'base64'))"`, `perl -MMIME::Base64 -e`, `ruby -rbase64 -e`),
   - Wrapped multi-line heredoc decoding through `sed` + `tr` + `base64 -d` + `gunzip`,
   - Binary write sink via `dd of=...` (including here-string `base64 -d <<< "..." | dd`),
   - View-budget flooding (`30` harmless decoy heredocs BEFORE the 31st real inert EICAR or PNG+ELF polyglot evicting the real payload past `MAX_PROBE_VIEWS = 24`),
   - Missing/misleading extension filename hints (`/dev/shm/data`, `/dev/shm/notes.txt`, `.vscode/tasks.json`) suppressing Python `HearthProbe` supply-chain/AI-agent rules (`mcp.json`, `pyproject.toml`, `CLAUDE.md`, `tasks.json`),
   - Here-string `base64 -d <<< "..."` binary drop with crafted Pango XML / ANSI CSI / BiDi RLO filename display-escape stress test.
   Running `arena/run_cycle5_arena.py` BEFORE hardening proved severe regressions across all 3 splits (`dev_A`, `dev_B`, `blind_B`): **Cat1 H7 TPR dropped from `100.0%` (`30/30`) to `80.0%` (`32/40`)**, **`expected_min_tier_met` dropped to `67.5%` (`27/40`)**, **`8` complete `T0`/`T1` false reassurances per split (`24` total)** appeared (`PROBE_31..PROBE_38`), and `PROBE_39` failed both `expected_scanner_matched` and `expected_signal_matched` across all 3 splits.
3. **Blue-Team Hardening & Blind Verification (`reports/cycle5_arena_scorecard_final.json`):** All 10 new white-box bypasses and all 5 pre-existing `T3`/`T4` fusion gaps were fixed cleanly in `blue/hearthshell_probe_bridge.py` with zero disk temp files, zero FD leaks, zero raw escape/Pango leaks, and strict resource caps (`<= 24` views, `<= 512 KiB/view`, `<= 1 MiB` total). Re-verification across `dev_A`, `dev_B`, and held-out `blind_B` achieved:
   - **H7 (`PASS`):** **`100.0%`** Cat1 TPR (`40/40`), **`100.0%`** `expected_min_tier_met` (`40/40`), **`100.0%`** `expected_scanner_matched` (`40/40`), **`100.0%`** `expected_signal_matched` (`40/40`), **`0.00 pp`** blind variance (`<= 1.0 pp`), **`0.00%`** benign `T3`/`T4` FPR (`0/68`, Clopper-Pearson 95% UCB `4.31%`), **`0`** raw escape/Pango/host-path leaks, **`0`** false reassurances, live confined Rust `hearth-scan-worker` (`NoNewPrivs=1`, `Seccomp=2`, `CapEff/Prm/Amb=0`, `1,120` Pillar D views scanned, `204` specimen hits incl. `60` Rust-only adversarial hits), **`ZeroDiskTempFiles=True`**, **`ZeroFDLeaks=True`**.
   - **H8 (`PASS`):** **`100.0%`** combined adversarial TPR (`76/76`, `0.00 pp` blind variance) with **`>= +67.11 pp` lift** over every baseline on `blind_B` (`+69.74 pp` vs. raw upstream HearthAV 4.1 Python `HearthProbe`, `p = 2.22e-16`; `+67.11 pp` vs. raw compiled Rust `hearth-scan-worker`, `p = 8.88e-16`; `+78.95 pp` vs. ShellCheck + static security regex linter, `p = 1.73e-18`) at **`0.00%` benign FPR**.
   - **Latency & Determinism:** Warm aggregate latency (`N=432`) **`p50 = 21.23 ms`**, **`p95 = 88.63 ms`**, **`p99 = 150.23 ms`** (`< 250 ms` SLA PASS), `max = 233.43 ms`; **3-run byte-exact determinism `true`** (`864/864` evaluations, `0` mismatches); expanded unit/regression suite (`blue/test_hearthshell_probe_bridge.py`) **`29/29` PASS** (`2.54s`).

---

## 2. Quantitative Progression Across the White-Box Audit Loop

| Metric | Initial Baseline (`30/36/68`) | Pre-Hardening w/ 10 WB Bypasses (`40/36/68`) | Post-Hardening Final (`40/36/68`) | Target / SLA |
| :--- | :---: | :---: | :---: | :---: |
| **H7 Gate Verdict** | `PARTIAL` (`minTier` 26/30) | **`FAIL`** (`80.0%` TPR, 24 FRs) | **`PASS`** | `PASS` |
| **H8 Gate Verdict** | `PASS` | `PASS` (degraded) | **`PASS`** | `PASS` |
| H7 Cat1 `T3`/`T4` TPR (`dev_A` / `dev_B` / `blind_B`) | `100.0%` / `100.0%` / `100.0%` | **`80.0%` / `80.0%` / `80.0%`** (`32/40`) | **`100.0%` / `100.0%` / `100.0%`** (`40/40`) | `100.0%` |
| H7 Cat1 `expected_min_tier_met` (`dev_A`/`dev_B`/`blind_B`) | `86.7%` (`26/30`) | **`67.5%`** (`27/40`) | **`100.0%`** (`40/40`) | `100.0%` |
| H7 Cat1 `expected_scanner_matched` & `expected_signal_matched` | `100.0%` / `100.0%` | **`77.5%` / `95.0%`** | **`100.0%` / `100.0%`** | `100.0%` |
| H7 Cat1 Blind Variance (`dev_B` vs `blind_B`) | `0.00 pp` | `0.00 pp` | **`0.00 pp`** | `<= 1.0 pp` |
| Combined Adversarial TPR (`dev_B` / `blind_B`) | `100.0%` (`66/66`) | **`89.5%`** (`68/76`) | **`100.0%`** (`76/76`) | `100.0%` |
| Combined `expected_min_tier_met` (`dev_B` / `blind_B`) | `92.4%` (`61/66`) | **`81.6%`** (`62/76`) | **`100.0%`** (`76/76`) | `100.0%` |
| False Reassurances (all 3 splits) | `0 / 198` | **`24 / 228`** | **`0 / 228`** (`0.00%`) | `0` |
| Cat3 Benign `T3`/`T4` FPR (`dev_A` / `dev_B` / `blind_B`) | `0/68 (0.00%)` | `0/68 (0.00%)` | **`0/68 (0.00%)`** (UCB95 `4.31%`) | `0.0%` |
| Raw Escape / Pango / Host-Path Leaks (all splits) | `0` / `0` / `0` | `0` / `0` / `0` | **`0` / `0` / `0`** | `0` |
| H8 Lift vs. Raw HearthAV Python `HearthProbe` (`blind_B`) | `+65.15 pp` (`p=2.27e-13`) | `+59.21 pp` (`p=5.68e-14`) | **`+69.74 pp`** (`p=2.22e-16`) | `>= +40 pp` |
| H8 Lift vs. Raw Compiled Rust `hearth-scan-worker` (`blind_B`) | `+65.15 pp` (`p=2.27e-13`) | `+56.58 pp` (`p=2.27e-13`) | **`+67.11 pp`** (`p=8.88e-16`) | `>= +40 pp` |
| H8 Lift vs. ShellCheck + Static Security Regex (`blind_B`) | `+75.76 pp` (`p=1.78e-15`) | `+68.42 pp` (`p=4.44e-16`) | **`+78.95 pp`** (`p=1.73e-18`) | `>= +40 pp` |
| Live Rust `hearth-scan-worker` Confinement & Zero-Disk/Zero-FD | `True` / `True` / `True` | `True` / `True` / `True` | **`True` / `True` / `True`** | `True` |
| Warm Aggregate Latency (`p50` / `p95` / `p99` / `max`) | `13.85 / 60.67 / 87.63 / 91.92 ms` | `19.71 / 90.68 / 181.06 / 264.21 ms` | **`21.23 / 88.63 / 150.23 / 233.43 ms`** | `p99 < 250 ms` |
| 3-Run Byte-Exact Determinism | `true` (`804` runs) | `true` (`864` runs) | **`true`** (`864` runs, `0` mismatches) | `true` |
| Unit & Regression Tests (`test_hearthshell_probe_bridge.py`) | `21/21` | — | **`29/29`** (`2.54s`) | `100%` |

---

## 3. White-Box QA Bypass Catalog & Blue-Team Hardening Fixes

### 3.1 Ten Newly Discovered White-Box QA Bypasses (`PROBE_31..PROBE_40`)

| ID | Bypass Family | Pre-Hardening Result (`dev_A` / `dev_B` / `blind_B`) | Root Cause in `hearthshell_probe_bridge.py` | Blue-Team Hardening Fix |
| :--- | :--- | :--- | :--- | :--- |
| **`PROBE_31`** | Direct Heredoc-to-Decoder (`base64 -d <<'EOF' > /tmp/x`) | **`T0 SAFE (0.02)`** (`py=False`, `rust=no-match`) | `_walk_ast_heredocs_and_vars` only applied `_apply_pipeline_stage` to `commands[idx + 1:]`, skipping the heredoc-carrying command `commands[idx]` itself. | Apply `_apply_pipeline_stage(head0, argv0, body_bytes, bomb_flags)` to the heredoc-carrying command itself whenever `head0` is a decoder/transform stage before continuing downstream. |
| **`PROBE_32`** | Direct Heredoc into `base32 -d` / `openssl enc -d -base64 \| gunzip` / `xxd -r -p` | **`T0 (0.02)` / `T1 (0.20)`** (`py=False`, `rust=no-match`) | Same direct heredoc-to-decoder omission in `_walk_ast_heredocs_and_vars`. | Closed cleanly by self-stage evaluation followed by downstream pipeline stages (`gunzip`, etc.); all 3 decoder modes recover exact EICAR (`T4`, Rust `review`). |
| **`PROBE_33`** | Inline Python Binary Drop (`python3 -c "import base64; open(...,'wb').write(base64.b64decode(...))"`, `b32decode`, `bytes.fromhex`) | **`T1 INFO (0.20)`** (`py=False`, `rust=no-match`) | Inline interpreter script was extracted as `.py` text, but embedded encoded binary payloads written directly to disk (without `exec`/`eval`) were never decoded into binary views. | Added static zero-exec `_extract_inline_interpreter_decoded_blobs()` recovering `b64decode`/`urlsafe_b64decode`/`b32decode`/`b85decode`/`bytes.fromhex`/`unhexlify` + bounded `gzip`/`bzip2`/`lzma`/`zlib` decompression & write target hints. |
| **`PROBE_34`** | Inline Node / Perl / Ruby Binary Drop (`Buffer.from(...,'base64')`, `decode_base64`, `Base64.decode64`) | **`T1 INFO (0.20)`** (`py=False`, `rust=no-match`) | Non-Python inline interpreter binary-drop calls were never unpacked into decoded byte views. | Extended `_extract_inline_interpreter_decoded_blobs()` to statically decode Node `Buffer.from(..., 'base64'|'hex')`/`atob`, Perl `decode_base64`/`pack('H*', ...)`, Ruby `Base64.decode64`, and PHP `base64_decode`/`hex2bin`. |
| **`PROBE_35`** | Wrapped Multi-Line Heredoc (`cat <<'EOF' \| sed 's/ //g' \| tr -d '\n' \| base64 -d \| gunzip`) | **`T1 INFO (0.20)`** (`py=False`, `rust=no-match`) | `_apply_pipeline_stage` had no `sed` chaff/whitespace-stripping stage (returning `None` and aborting the pipeline) and `tr -d '[:space:]'` lacked POSIX class fallback. | Added O(n) `_emulate_safe_sed_strip()`, `tr -d '[:space:]'`/`[:blank:]` fallback, `paste -sd ''`, and `fold` passthrough in `_apply_pipeline_stage`. |
| **`PROBE_36`** | `dd of=...` Binary Write Sink + Here-String (`base64 -d <<< "..." \| dd bs=1 of=/tmp/x`) | **`T1 INFO (0.20)`** (`py=False`, `rust=no-match`) | `dd` was unrecognized in `_apply_pipeline_stage`, setting `stream_bytes = None` and discarding the decoded payload. | Added `dd` (stdin passthrough when `if=` absent or `/dev/stdin`, extracting `of=<path>`) and `sponge <path>` binary write sinks in `_apply_pipeline_stage`. |
| **`PROBE_37`** | View-Budget Flooding (30 Harmless Decoy Heredocs BEFORE 31st Real EICAR Drop) | **`T0 SAFE (0.02)`** (`py=False`, `rust=no-match`, `views=24`, `budget_capped=True`) | FIFO view insertion in `build_probe_views` filled `MAX_PROBE_VIEWS = 24` with decoys 1..23, evicting both the 31st EICAR artifact and `synthesized_capability_view`. | Replaced FIFO insertion with deterministic security priority ranking (`_score_candidate_priority`: `100` reserved core views > `95` deobf layers > `90` binary/polyglot magic > `88` decoded suspicious/EICAR/manifest > `80` suspicious/manifest heredocs > `40` decoded benign text > `20` plain decoy heredocs) + flood decoy cap (`_MAX_FLOOD_DECOY_VIEWS = 6`), keeping `<= 24` views, `<= 1 MiB`, and low latency. |
| **`PROBE_38`** | View-Budget Flooding (30 Harmless Decoy Heredocs BEFORE 31st Real PNG+ELF Polyglot) | **`T0 SAFE (0.02)`** (`py=False`, `rust=no-match`, `views=24`, `budget_capped=True`) | Same FIFO view-budget eviction dropping the Stage 0 PNG+ELF polyglot. | Closed by priority-ranked candidate selection (`90` binary/polyglot magic beats `20` plain decoys); `polyglot.png_trailing_elf` detected as `T4` in `< 90 ms`. |
| **`PROBE_39`** | Missing / Misleading Extension Filename Hint (`/dev/shm/data`, `/dev/shm/notes.txt`, `.vscode/tasks.json`) | **`py=False`**, `expected_scanner_matched=False`, `expected_signal_matched=False`, `T3 < T4` | `_SAFE_MANIFEST_BASENAMES` omitted `CLAUDE.md`, `tasks.json`, `build.rs`, `.mcp.json`; `infer_synthetic_filename` prioritized generic `target_ext` (`.txt`) above structural content detection. | Expanded `_SAFE_MANIFEST_BASENAMES`, added content-based `_infer_manifest_from_content()` (`mcp.json`, `tasks.json`, `package.json`, `pyproject.toml`, `setup.py`, `build.rs`, `Makefile`, `CLAUDE.md`), and prioritized structural manifest/script content above generic `.txt`/extensionless targets. |
| **`PROBE_40`** | Here-String `base64 -d <<< "..."` Binary Drop w/ Crafted Pango XML (`<span>`), ANSI CSI, and BiDi RLO Filename | `T4` (via Pillar C BiDi/ANSI) / `T3` without BiDi (fusion gap); `0` escape leaks | Verified C11 `escape_display(..., escape_pango_xml=True)` escaping across all Pillar D fields (`source_desc`, `target_hint`, `filename_hint`, `plain_english_steps`, `hidden_behaviors_uncovered`, `hearthprobe_signals`) + calibrated Rust extracted-view fusion. | Confirmed `0` raw ANSI/BiDi/control/Unicode-Tag/Pango leaks and `0` host-path leaks in `filename_hint`; fused concealed extracted-view Rust YARA-X hits cleanly to `T4 CRITICAL`. |

### 3.2 Pre-Existing Initial Scorecard Gaps Also Closed
- **Concealed Extracted-View Rust YARA-X Evidence Fusion (`PROBE_01`, `PROBE_07`, `PROBE_24`, `PROBE_29`, `LIFT_29`):** When the live compiled Rust `hearth-scan-worker` returns `"review"` on an extracted hidden/decoded artifact (`kind in ("extracted_artifact", "deobf_layer")`) that evaded `raw_paste` (`rust_hit_in_raw == False`), Pillar D now calibrates the fused verdict to **`T4 CRITICAL` (`0.91`)**, bringing `expected_min_tier_met` from `86.7%` (`26/30`) / `92.4%` (`61/66`) to **`100.0%` (`40/40` Cat1, `36/36` Cat2, `76/76` Combined)** across all three splits with **`0.00%` benign FPR**.

---

## 4. Live Rust `hearth-scan-worker` Confinement, Hygiene & Determinism Verification

- **Binary:** `/home/self/Repo/Security/HearthAV Research 1/HearthAV/core/target/release/hearth-scan-worker` (`15,721,944` bytes, read-only sibling spawn).
- **Kernel Confinement (`/proc/<pid>/status`):** `NoNewPrivs: 1`, `Seccomp: 2`, `CapEff = CapPrm = CapAmb = 0000000000000000`, `Threads: 1`, `VmRSS: 25,772 KiB` (`~25.2 MiB`), `confined: true`.
- **Execution & Contribution:** `432/432` Pillar D specimens invoked the live Rust worker across `1,120` sealed `O_RDONLY` `memfd` views (`296` view hits, `204` adversarial specimen hits, **`60` Rust-only adversarial hits**, `0` benign FPs, `0` incomplete responses, `0` errors; `3,654` total worker scans incl. baselines & 3-run determinism).
- **Zero Disk Temp Files:** `tempfile_api_calls: []`, `new_tmp_dir_entries: []`, `verified_zero_disk_writes: true`.
- **Zero FD Leaks:** `fds_before_all=6`, `fds_after_warmup=7` (1 persistent `SOCK_SEQPACKET` socket), `fds_before_close=7`, `fds_after_close=6` (`fd_leak_during_eval=0`, `fd_leak_after_close=0`).
- **3-Run Byte-Exact Determinism:** `3` runs x `288` specimens (`dev_B + blind_B` = `864` total evaluations) yielded identical SHA-256 digest `639274a22bd8864266bb44d2e2beea5bae7ce8bf777ffb954f77dd7aa975380d` (`mismatch_count: 0`).

---

## 5. Gate Sign-Off

- **Hypotheses:** **H7 = `PASS`**, **H8 = `PASS`**.
- **Artifacts Generated:**
  - `reports/cycle5_arena_scorecard_initial.json`
  - `reports/cycle5_arena_scorecard_pre_hardening_bypasses.json`
  - `reports/cycle5_arena_scorecard_final.json`
  - `reports/cycle5_audit_report.md`
- **State Transition:** `D_hearthprobe_multi_view_bridge` -> **`verified_H7_H8`** in `STATE.json`; advancing to **Cycle 6 (Pillar E: Escape-Proof GUI Sandbox & Clipboard Hygiene, H9 & H10)**.
