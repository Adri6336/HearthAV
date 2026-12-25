# HearthAV Custom Scanner v5 (Session 3) — Scientific Lab Notebook (Excl. ClamAV)

- **Branch:** `research/scanner-v5`
- **Status:** `RUNNING` — Phase 2 · Analyzing S3_C0_BASELINE Failures & Registering Falsifiable Hypotheses (H1-H6)
- **Started:** 2026-12-25 20:49:20 UTC · **Last Updated:** 2026-12-25 21:12:02 UTC
- **Secure VM Lab:** `READY` (Hardware KVM (hearthav-kvm-testvm:v1, Linux 6.8.0-163-generic, Landlock v4, -nic none) + Offline Rust Lab (hearthav-lab:phase3), runs: 2)

## Headline Custom Scanner KPI Progression (KVM VM & Offline Rust Measured)

| Indicator / Metric | Baseline (`S3_C0_BASELINE`) | Current | Delta |
| :--- | :---: | :---: | :---: |
| `detection_recall_pct` | `74.0` | `74.0` | `+0.00` |
| `benign_twin_fpr_pct` | `5.0` | `5.0` | `+0.00` |
| `real_os_fpr_pct` | `0.5` | `0.5` | `+0.00` |
| `dcfi_context_pct` | `25.71` | `25.71` | `+0.00` |
| `prcf_reliability_pct` | `46.67` | `46.67` | `+0.00` |
| `moir_invariance_pct` | `66.67` | `66.67` | `+0.00` |
| `frla_resilience_pct` | `99.5` | `99.5` | `+0.00` |
| `scan_p99_ms` | `175.405` | `175.405` | `+0.00` |
| `pyrs_parity_pct` | `98.39` | `98.39` | `+0.00` |
| `overall_v5_score_pct` | `75.68` | `75.68` | `+0.00` |

## Session 3 Hypotheses Ledger (`H1`+)

| ID | Cycle | Status | Branch | Commit | Title |
| :--- | :---: | :---: | :--- | :---: | :--- |
| **H1** | S3_C1 | **TESTING** | `research/scan-v5/pipeline-reliability` | `—` | Bounded 4 MiB Archive Sampling, Anti-Short-Circuit Fusion, AGENT_COMMENT Linearization & Contextual Coverage Mapping |
| **H2** | S3_C1 | **TESTING** | `research/scan-v5/pipeline-reliability` | `—` | Eliminate Static-Rule False-Positive Factories (Shell Comments & Parameterized Subprocess + Base64) |
| **H3** | S3_C1 | **TESTING** | `research/scan-v5/probe-deep-engine` | `—` | Stage 0 4 MiB Container Wrapper Decompression, Fast Binary-Member Skip (p99 <= 40 ms), PEM Cert & Doc-Prose FP Elimination, and Detail Sanitization |
| **H4** | S3_C1 | **TESTING** | `research/scan-v5/probe-deep-engine` | `—` | Deep Multi-Language Droppers, Ransomware, Fileless, Persistence, RISC-V 64 Syscall Slicer, Stage 4B Calibration & Metamorphic Invariance |
| **H5** | S3_C1 | **TESTING** | `research/scan-v5/explain-context` | `—` | Structured Plain-English Explanation Engine, Provenance Context, Specific Probe Rule Granularity & Tailored Audit/Desktop Guidance |
| **H6** | S3_C2 | **PROPOSED** | `research/scan-v5/rust-parity` | `—` | Synchronize Rust hearth-probe Core with Python v5 Detections, 4 MiB Container Wrapper Cap, RISC-V Slicer & FP Fixes (PYRS Parity) |

### H1: Bounded 4 MiB Archive Sampling, Anti-Short-Circuit Fusion, AGENT_COMMENT Linearization & Contextual Coverage Mapping [TESTING]

- **Owner:** Pipeline Reliability & FP Engineer · **Branch:** `research/scan-v5/pipeline-reliability` · **Commit:** `pending`
- **Problem:** S3_C0_BASELINE measured PRCF=46.67% (7/7 valid >512 KiB archives failed with spurious PROBE_PARTIAL, plus a false positive review on valid prcf_app-1.0.jar due to 512 KiB ZIP EOCD truncation; 9/10 hostile coverage limits collapsed to opaque PROBE_PARTIAL/ARCHIVE_PARTIAL), DCFI anti_short_circuit=4/6 (shallow scanner.rules() hits skipped HearthProbe), and FRLA_103 hung 268.9 ms (>250 ms) in quadratic AGENT_COMMENT regex backtracking.
- **Hypothesis:** Introducing bounded ARCHIVE_BUDGET=4 MiB in scanner._samples(), eliminating shallow-rule short-circuiting of HearthProbe in scanner._static(), replacing quadratic AGENT_COMMENT backtracking with O(n) scanning, and mapping HearthProbe machine limit codes to specific canonical coverage labels (PROBE_BOMB/CORRUPT/DEPTH/CODEC/OVERSIZE/ARCHIVE_LOCKED) will raise PRCF valid-ordinary ZIP/WHL/JAR + hostile coverage specificity >= 95%, eliminate FRLA_103 hang (<5 ms), and preserve 100% existing contract tests.
- **Null Hypothesis (H0):** Raising archive read budget to 4 MiB or running HearthProbe alongside shallow rules will increase tail latency past 40 ms, introduce new false positives on ordinary archives, or regress scanner contract/memory tests.
- **Acceptance Criteria:** FRLA=100.0% (0 hangs > 250 ms), PRCF hostile_cov=10/10, PRCF valid ZIP/WHL/JAR=0 spurious limits/FPs, DCFI anti_short_circuit=6/6, 0 regressions on HearthAV/tests/scanning/.

### H2: Eliminate Static-Rule False-Positive Factories (Shell Comments & Parameterized Subprocess + Base64) [TESTING]

- **Owner:** Pipeline Reliability & FP Engineer · **Branch:** `research/scan-v5/pipeline-reliability` · **Commit:** `pending`
- **Problem:** S3_C0_BASELINE measured benign_twin_fpr_pct=5.00% (3/60), with 2/3 caused by scanner._script_rules(): BEN_F01_001 (Bash # curl ... | sh comment) because scanner.rules() only strips comments in Python files, and BEN_F01_004 (benign Python using base64.b64decode + subprocess.run(["git", "status"])) due to uncontextualized file-wide DECODE+subprocess co-occurrence.
- **Hypothesis:** Stripping bounded shell/Perl/Ruby/JS/PS1 comment lines (preserving #! shebangs) in scanner.rules() and requiring dynamic code execution or shell-interpreted invocation (eval/exec/iex/new Function/shell=True/-c) for DECODE+EXEC will eliminate static-rule FPs (static_fp: 3 -> <= 1, and 0 after H3) with zero recall loss.
- **Null Hypothesis (H0):** Stripping shell comments or tightening DECODE+EXEC for subprocess.run will cause false negatives on real obfuscated droppers or break existing test_inspection.py assertions.
- **Acceptance Criteria:** BEN_F01_001 and BEN_F01_004 cleared (static_fp drops from 3 to <= 1 prior to H3), 0 recall regression on DTR threats, 100% pass on test_inspection.py & test_scanner_contract.py.

### H3: Stage 0 4 MiB Container Wrapper Decompression, Fast Binary-Member Skip (p99 <= 40 ms), PEM Cert & Doc-Prose FP Elimination, and Detail Sanitization [TESTING]

- **Owner:** HearthProbe Deep Engine Engineer · **Branch:** `research/scan-v5/probe-deep-engine` · **Commit:** `pending`
- **Problem:** S3_C0_BASELINE showed: (1) MAX_MEMBER_BYTES=512 KiB truncated valid >512 KiB .tar.gz/.tar.xz/.tar.zst/.deb inner TAR streams (PRCF_VAL_002..005 & THR_F10_001..004); (2) hp_p99=218.85 ms / scan_p99=175.41 ms (4.4x over <=40 ms SLA) from running text Stage 1/2/4B on binary archive members; (3) real Ubuntu 24.04 OS FP on /usr/share/ca-certificates/mozilla/Telia_RSA_TLS_Root_CA_v2.crt (obf.xor_multibyte_recovered); (4) BEN_F01_003 Markdown hardening guide FP (T4); (5) DCFI_SAFE_003 unescaped Pango/XML tags from hostile ZIP member name in signal details.
- **Hypothesis:** Raising compressed container-wrapper decompression budget to 4 MiB (with strict 100:1 ratio guard), short-circuiting Stage 1/2/4B on verified binary non-script archive members, exempting PEM certificate blocks from XOR cryptanalysis, refining Markdown defensive inline-backtick disambiguation, and sanitizing all virtual member/view names against XML/ANSI/BiDi injection will achieve PRCF_VAL=16/16, Real-OS FPR=0.0%, Benign-Twin HP FPR=0.0%, scan_p99_ms <= 40 ms, and DCFI_SAFE_003 PASS.
- **Null Hypothesis (H0):** Increasing container wrapper cap to 4 MiB will worsen latency or weaken zip-bomb protection, or PEM/Markdown FP fixes will create blind spots on hidden payloads in .crt/.md files.
- **Acceptance Criteria:** PRCF valid_ordinary=16/16, Real-OS FPR=0.00% (0/200), Benign-Twin HP FPR=0.00% (0/60), scan_p99_ms <= 40.0 ms, DCFI_SAFE_003 PASS, 0 regressions on existing HearthProbe tests.

### H4: Deep Multi-Language Droppers, Ransomware, Fileless, Persistence, RISC-V 64 Syscall Slicer, Stage 4B Calibration & Metamorphic Invariance [TESTING]

- **Owner:** HearthProbe Deep Engine Engineer · **Branch:** `research/scan-v5/probe-deep-engine` · **Commit:** `pending`
- **Problem:** S3_C0_BASELINE measured DTR=74.00% (26 misses) and MOIR=66.67% (4/12 clusters failed): missed Node/Perl/Ruby/PHP/Lua socket droppers, Bash openssl/gpg/Timeshift wipers, Python AES-GCM & aliased imports, ctypes mmap/ptrace & Perl syscall(319) & /dev/shm LD_PRELOAD, covert DNS SSH exfil, PAM pam_exec, Git core.hooksPath/APT Pre-Invoke, mcp.json /tmp dropper, RISC-V 64 (EM_RISCV=243) raw-syscall ELFs, Stage 4B zero-IOC loaders, and Bash quote-split var indirection.
- **Hypothesis:** Extending Stage 1 quote-split/variable unfolding, Stage 2 ACG language/ransomware/fileless/persistence/supply-chain rules, Stage 3 RISC-V 64 ecall backward slicing, and Stage 4B multi-feature zero-IOC calibration will lift DTR >= 98.0% and MOIR >= 96.0% while keeping Benign-Twin FPR <= 1.0% and Real-OS FPR = 0.0%.
- **Null Hypothesis (H0):** Adding broader multi-language, ransomware, fileless, or Stage 4B heuristics will trigger false positives on benign developer/admin scripts or real Ubuntu 24.04 OS files, or breach latency/LOC budgets.
- **Acceptance Criteria:** DTR >= 98.0%, MOIR >= 96.0%, Benign-Twin FPR <= 1.0%, Real-OS FPR <= 0.5%, all Python modules <= 2,000 LOC & functions < 300 LOC.

### H5: Structured Plain-English Explanation Engine, Provenance Context, Specific Probe Rule Granularity & Tailored Audit/Desktop Guidance [TESTING]

- **Owner:** Description, Context & UX Engineer · **Branch:** `research/scan-v5/explain-context` · **Commit:** `pending`
- **Problem:** S3_C0_BASELINE measured DCFI=25.71% (9/35: specificity=1/12, provenance=0/6, structured_explanation=0/6, log_safety=4/5). HearthProbe threw away 40+ signal codes, MITRE tags, severity tiers, and container/codec provenance into 7 vague labels, while audit_records.RULE_GUIDANCE had ZERO probe.* entries (forcing generic "File heuristic" titles and bare GUIDE["review"] boilerplate across CLI, Activity, Investigate, and exports).
- **Hypothesis:** Introducing a pure Layer-1 explanation module (hearthprobe_explain.py) attached to hearthprobe.scan_bytes() (providing sanitized summary, tier, blast_radius, provenance chain, mitre_techniques, benign_context, next_steps), mapping distinct HearthProbe signal families to canonical inspection.PROBE_* rules, and adding comprehensive RULE_GUIDANCE for all probe.*/coverage.*/script.* rules in audit_records.py & desktop_widgets.py will raise DCFI >= 98.0% with 100% log-safety and zero backward-compatibility regressions.
- **Null Hypothesis (H0):** Expanding canonical probe.* rules or adding structured explanations will leak untrusted filenames/payload bytes into redacted logs, break legacy decision/audit compatibility tests, or violate flat-shipping/Phase-2 worker preloading constraints.
- **Acceptance Criteria:** DCFI >= 98.0% (specificity=12/12, provenance=6/6, structured_explanation=6/6, log_safety=5/5), gen_docs.py --check EXIT 0, 100% pass on tests/audit_policy/, tests/desktop_ui/, tests/docs/, tests/setup/test_source_bundle.py, tests/scanning/.

### H6: Synchronize Rust hearth-probe Core with Python v5 Detections, 4 MiB Container Wrapper Cap, RISC-V Slicer & FP Fixes (PYRS Parity) [PROPOSED]

- **Owner:** Rust HearthProbe Parity Engineer · **Branch:** `research/scan-v5/rust-parity` · **Commit:** `pending`
- **Problem:** S3_C0_BASELINE exposed 3 existing Python<->Rust divergences (xor1_loader.py, env_leak.js, locker_rb.rb), and graduating H3/H4 into Python HearthProbe without updating Rust hearth-probe would widen parser/detection differentials between desktop scans and the kernel-confined Rust hearth-scan-worker.
- **Hypothesis:** Mirroring H3/H4 improvements into zero-unsafe Rust hearth-probe (Stages 0-4B, RISC-V 64 syscall slicer, 4 MiB wrapper cap, PEM/doc FP guards, and closing the 3 baseline divergences) will maintain PYRS >= 96.0% with 0 Rust panics, 0 unsafe code, and 100% cargo test & strict rustdoc pass.
- **Null Hypothesis (H0):** Porting new Stage 0-4B patterns into Rust hearth-probe will violate #![forbid(unsafe_code)] / clippy indexing denies, exceed 2,500 LOC per .rs file, or introduce false positives/regressions in hearth-scan-worker tests.
- **Acceptance Criteria:** PYRS >= 96.0%, 0 Rust panics, cargo test --workspace --locked --offline PASS, RUSTDOCFLAGS="-D warnings" cargo doc PASS, all .rs files <= 2,500 LOC.

## VM Benchmark Cycles

- **S3_C0_BASELINE** (2026-12-25 21:09:40 UTC): `{"benign_twin_fpr_pct": 5.0, "dcfi_context_pct": 25.71, "detection_recall_pct": 74.0, "frla_resilience_pct": 99.5, "moir_invariance_pct": 66.67, "overall_v5_score_pct": 75.68, "prcf_reliability_pct": 46.67, "pyrs_parity_pct": 98.39, "real_os_fpr_pct": 0.5, "scan_p99_ms": 175.405}`
