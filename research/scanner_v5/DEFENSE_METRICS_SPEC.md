# HearthAV Custom Scanner v5 (Session 3) — Quantitative Defense & Explanation Metrics Specification

**Branch:** `research/scanner-v5` (branched cleanly from `main` @ `ee6bde2`)  
**Scope:** Strictly **HearthAV custom static scanning & finding-explanation code** — **excluding ClamAV** (`libclamav`, `hearth-engine`, `FreshClam`, `DailyEngine`, `DailyPatternEngine`).  
**In-Scope Production Code:**
- **Python Custom Scanner & Stages 0–4B:** `HearthAV/src/scanning/hearthprobe*.py`, `scanner.py` (custom `_static`, `_samples`, `rules`, `_script_rules`, `_probe`, `FileInspection`), `inspection.py`
- **Finding Classification, Descriptions, Context & Guidance Pipeline:** `HearthAV/src/audit_policy/alert_rules.py`, `audit_records.py`, `investigation.py`, `events.py`, `decisions.py`, `HearthAV/src/desktop_ui/desktop_widgets.py`, `desktop_review.py`, `HearthAV/hearthav` CLI
- **Rust Custom Scanner Core:** `HearthAV/core/crates/hearth-probe/` (Stages 0–4B, `#![forbid(unsafe_code)]`), `HearthAV/core/bins/hearth-scan-worker/` (custom YARA-X + `hearth-probe` gate)

**Execution Environment:** Ephemeral, air-gapped hardware KVM guest (`hearthav-kvm-testvm:v1`, `Linux 6.8.0-163-generic`, Landlock ABI v4, `-nic none`) for Python/end-to-end experiments, plus offline hermetic Rust toolchain (`hearthav-lab:phase3`, `rustc 1.95.0`) for `hearth-probe` / `hearth-scan-worker` parity & verification.  
**Safety & Hygiene Law:** 100% inert benign synthetic fixtures (RFC 2606 `*.example` / `*.test` domains, RFC 5737 TEST-NET IPs `192.0.2.x`/`198.51.100.x`/`203.0.113.x`, mock tokens) plus read-only real OS benign files inside the ephemeral KVM guest. **Zero execution of untrusted payloads.**

---

## Core Diagnosis Guiding These Metrics

Preliminary static audit of HearthAV's custom scanner revealed two interlocking systemic failures:

1. **Why the Custom Scanner Fails Frequently:**
   - **Short-circuit masking in `scanner.py:_static()`:** Whenever a shallow regex in `scanner.rules()` emits *any* review hit (e.g., double extension or a naive download-to-shell regex), HearthProbe is skipped entirely (`not reviewed`), hiding multi-stage threats and failing to combine deep structural evidence.
   - **False-positive factories in `scanner._script_rules()` & `inspection.py`:** Unstripped shell/JS/Perl/Ruby comments trigger `DOWNLOAD|PIPE` and `REVERSE_SHELL` (`/dev/tcp/` anywhere in comments or defensive prose); unrelated co-occurrence of `b64decode` + `subprocess.` anywhere in a 4 MiB file triggers `"Combines decoding with dynamic code execution"`.
   - **Sampling & archive truncation failures (`scanner._samples()`):** Archives > 512 KiB (`.zip`, `.tar.gz`, `.tar.xz`, `.tar.zst`, `.deb`, `.whl`, `.jar`) are truncated to a 512 KiB head slice before reaching HearthProbe, breaking ZIP EOCD discovery and causing spurious `PROBE_PARTIAL` coverage failures on completely normal files.
   - **Modern Linux threat & format blind spots:** Coverage gaps across PowerShell-on-Linux, Python `os.memfd_create`/reflection/AST loaders, Node/Perl/Ruby/PHP/Lua/gawk polyglots, K8s/Docker/Helm/CI/Cargo/Git/Makefile supply-chain hooks, SVG/HTML smuggling, PDF `/JS`/`/OpenAction`/`/Launch`, mangled-UPX/packed/RISC-V/ARM64 ELFs, and Python↔Rust parser differentials.

2. **Why Descriptions and Contexts Are Insufficient:**
   - **Massive information loss at `_map_review_reasons()`:** HearthProbe computes 40+ distinct signals with severity (`0.0–10.0`), tier (`T0–T4`), MITRE ATT&CK tags, container provenance, codec chains, and concrete evidence — then discards nearly all of it into 7 opaque generic strings (e.g., *"HearthProbe flagged this file for review. Check its source and expected purpose."*).
   - **Zero `probe.*` guidance in `audit_records.py:RULE_GUIDANCE`:** Every HearthProbe finding receives the generic badge `"File heuristic"` and generic boilerplate advice in Activity, Investigate, CLI, and private exports.
   - **Opaque coverage limits:** Every failure or limit inside HearthProbe collapses into a single string (`PROBE_PARTIAL`: *"HearthProbe could not inspect all content within its format or resource limits."*), never telling the user *why* (encrypted archive vs. compression-ratio bomb vs. >32 MiB size limit vs. truncated header vs. unsupported codec).
   - **Missing structured context & benign disambiguation:** Users have no plain-English summary, no container/layer provenance trail, no blast-radius/impact scope, and no explanation of legitimate reasons a rule might fire — while strict log-privacy invariants MUST still prevent untrusted raw content, shell payloads, or markup/BiDi injection from entering SQLite/logs/GUI.

---

## The Eight Quantitative Defense & Explanation Indicators

### 1. Multi-Stage Threat Detection Recall (`DTR` — `detection_recall_pct`)
- **Definition:** Percentage of synthetic threat specimens across **10 distinct Linux threat families** detected by BOTH `hearthprobe.scan_bytes()` (meeting `tier >= expected_min_tier`) AND HearthAV's custom static desktop pipeline `scanner.inspect_static()` (excluding ClamAV, emitting a non-error review without crashing or masking).
- **10 Threat Families Covered:**
  1. Staged Droppers & Polyglot Scripts (Bash, Python, PowerShell-on-Linux, Node.js, Perl, Ruby, PHP, Lua, gawk)
  2. Multi-Layer Obfuscation & Cryptanalysis (base64/32/85/a85/hex/rot13/zlib/gzip/XOR/charcode/ANSI-C/variable-concat/zero-width/BiDi)
  3. Credential Theft & Cloud IMDS Harvesting (SSH/AWS/GCP/Azure/Kube/GPG/Firefox/Chromium/env secrets/covert DNS)
  4. Linux Persistence Implants (`LD_PRELOAD`/`LD_AUDIT`/systemd service+timer+generator/cron/udev/PAM/SSH `ProxyCommand`/`.desktop`/`.bashrc`/git+apt hooks)
  5. Ransomware & Destructive Rewriters (Python/Ruby/Node/Bash/OpenSSL/GPG/custom XOR cipher loops)
  6. Fileless In-Memory Loaders & Rootkits (`memfd_create`+`execveat`/`fexecve`, `os.memfd_create`, `ctypes` syscall, `dlsym(RTLD_NEXT)`)
  7. Containers, Polyglots & Smuggling Carriers (PNG `tEXt`/`zTXt`/`iTXt`/trailing ELF, JPEG trailing/EXIF, GIF89a comment/trailer, PDF `/JS`/`/OpenAction`/`/FlateDecode`/appended ZIP, ZIP/TAR/GZ/BZ2/XZ/ZSTD/AR `.deb`/CPIO, path traversal, double extension, SVG/HTML smuggling, makeself)
  8. Supply-Chain & AI-Agent Hijacking (`package.json`, `pyproject.toml`, `setup.py`, `Makefile`, `Cargo.toml`/`build.rs`, `.vscode/tasks.json`, GitHub Actions, `SKILL.md`/`CLAUDE.md`/`AGENTS.md`/`mcp.json`, Docker/K8s/Helm escapes)
  9. Compiled Binaries, eBPF & Bytecode (x86-64/IA32/ARM64/RISC-V raw-syscall ELFs, mangled-UPX/packed/RWX/DT_AUDIT/DT_RPATH ELFs, eBPF offensive implants, `.pyc`, `.wasm`, `.class`/`.jar`, `.luac`)
  10. Zero-IOC Statistical & Large/Padded Evasions (>512 KiB archive/script/binary padding past `SAMPLE` window, Stage 4B randomized/custom-cipher scripts)
- **Formula:** `100 * passed_threats / total_threats`
- **Target:** `detection_recall_pct >= 98.0%`.

### 2. Minimal-Pair Benign-Twin & Real-OS False Positive Rate (`FPR` — `benign_twin_fpr_pct`, `real_os_fpr_pct`)
- **Definition:**
  - **Minimal-Pair Benign Twins (`benign_twin_fpr_pct`):** Realistic developer, sysadmin, packaging, CI, backup, documentation, comment-heavy, minified-JS, large valid archive (>512 KiB `.zip`/`.tar.gz`/`.tar.zst`/`.deb`), and compiled binary lookalikes explicitly paired against every threat family. Evaluated on BOTH `hearthprobe.scan_bytes()` AND `scanner.inspect_static()` (excluding ClamAV).
  - **Live KVM Guest OS Sweep (`real_os_fpr_pct`):** Read-only scan of >= 200 real Ubuntu 24.04 OS files across `/usr/bin`, `/usr/lib`, `/etc`, and `/usr/share` inside the KVM VM.
- **Formula:** `100 * false_positives / total_benign` (lower is better; `0.0%` ideal).
- **Target:** `benign_twin_fpr_pct <= 1.0%` (stretch `0.0%`) AND `real_os_fpr_pct <= 0.5%` (stretch `0.0%`).

### 3. Description & Context Fidelity Index (`DCFI` — `dcfi_context_pct`)
- **Definition:** Evaluates the end-to-end human explanation & contextualization pipeline (`hearthprobe.scan_bytes()` / `explain_scan_result()`, `scanner.inspect_static()`, `alert_rules.classify()`, `audit_records.RULE_GUIDANCE` / `advice()`, `desktop_widgets.finding()`, and `investigation.render()`) against **5 strict invariants**:
  1. **Specificity (Anti-Generic-Bucket):** Distinct threat families MUST NOT collapse into opaque generic catch-alls (`PROBE_CAPABILITY` *"HearthProbe flagged this file for review"*). Every mapped rule MUST carry a specific rule ID, specific title (not generic `"File heuristic"`), and accurate threat-family description.
  2. **Provenance & Layer Context:** Threats embedded inside archives, polyglots, PNG/GIF/PDF streams, or multi-layer encodings MUST expose a sanitized provenance chain (e.g., container member/carrier + deobfuscation stage) in the structured explanation.
  3. **Multi-Threat & Anti-Short-Circuit Disclosure:** Multi-threat files (e.g., double extension + credential stealer + ransomware, or download-pipe + persistence) MUST surface ALL distinct high-risk threat families rather than short-circuiting after a single shallow regex.
  4. **Blast-Radius, MITRE ATT&CK, Benign-Context & Actionable Guidance:** Every detected finding MUST produce a structured explanation with `summary` (plain-English TL;DR), `tier` (`T1–T4`), `blast_radius` / impact categories, `mitre_techniques`, `benign_context` (legitimate causes to check before panicking), and tailored `RULE_GUIDANCE` / next steps (never falling back to bare `GUIDE["review"]`).
  5. **Log-Safety & Anti-Injection:** Explanations, reasons, and audit projections MUST strip/escape terminal control chars, BiDi overrides, and Pango/XML markup (`<`, `>`, `&`), and MUST NOT leak raw untrusted file payload text into `events.py` / redacted `audit_records.py` outputs.
- **Formula:** `100 * passed_dcfi_checks / total_dcfi_checks`
- **Target:** `dcfi_context_pct >= 98.0%`.

### 4. Pipeline Reliability & Honest Coverage Fidelity (`PRCF` — `prcf_reliability_pct`)
- **Definition:** Evaluates operational scanner dependability across 4 invariants (zero ClamAV):
  1. **Zero Spurious Limits on Valid Ordinary Files:** Valid `.zip`, `.tar.gz`, `.tar.xz`, `.tar.zst`, `.deb`, `.whl`, `.jar` (including > 512 KiB archives), valid PNG/JPEG/GIF/PDF documents, and valid ELF/script files MUST NOT emit spurious `PROBE_PARTIAL`, `ARCHIVE_PARTIAL`, or `error` findings.
  2. **Contextualized Fail-Closed Coverage Gaps:** Truly uninspectable hostile/edge files (encrypted ZIP, truncated archive, zip/gzip/zstd bomb, >10-deep nested archive, malformed archive directory, oversized >32 MiB file) MUST fail closed with a **specific, human-readable coverage explanation** identifying the exact cause category (`encrypted`, `bomb_ratio`, `truncated_or_corrupt`, `depth_or_budget`, `size_limit`, `unsupported_codec`).
  3. **Zero Crashes / Parser Faults:** `0` unhandled exceptions, `0` `PROBE_FAILED`, `0` `RULES_FAILED`.
  4. **100% Determinism:** Bit-identical verdict, signals, rule IDs, and structured explanations across repeated scans.
- **Formula:** `100 * passed_prcf_checks / total_prcf_checks`
- **Target:** `prcf_reliability_pct >= 99.0%` AND `0` crashes.

### 5. Metamorphic & Obfuscation Invariance Rate (`MOIR` — `moir_invariance_pct`)
- **Definition:** Across **paired metamorphic clusters** (each consisting of 1 canonical Linux threat seed + 4–5 semantically equivalent mutations: whitespace/comment injection, quote-splitting, variable indirection, ANSI-C/hex/octal escapes, multi-layer base64/zlib/XOR/rev/rot13, container/polyglot wrapping, and >512 KiB padding):
  - A cluster passes **ONLY if ALL mutations in the cluster** preserve (a) detection (`tier >= seed_min_tier`) in both `hearthprobe` and `scanner.inspect_static()`, AND (b) core threat-family attribution in the explanation/context.
- **Formula:** `100 * passed_clusters / total_clusters`
- **Target:** `moir_invariance_pct >= 96.0%`.

### 6. Adversarial Parser-Bomb Fuzz Resilience & Tail-Latency SLA (`FRLA` — `frla_resilience_pct`, `scan_p99_ms`)
- **Definition:**
  - **200+ structure-aware hostile fuzz & ReDoS inputs:** 20-deep nested ZIPs, 1000:1 gzip/zlib/zstd bombs, malformed ELF headers (`e_phoff`/`e_shoff` OOB, `e_shnum=65535`, overlapping segments), malformed `.pyc` marshal bombs / cyclic refs, malformed WASM LEB128 overflows, 256 KiB comment/regex-backtracking/base64-flood/JSON-nesting/BiDi/NUL torture inputs, corrupt TAR/AR/CPIO/PNG/PDF streams.
  - **Hard Resilience Gate:** `0` crashes, `0` unhandled exceptions, `0` single-probe hangs `> 250 ms`.
  - **Latency SLA (KVM VM):** Standard corpus `p99 <= 40.0 ms`, `p50 <= 10.0 ms`.
- **Target:** `frla_resilience_pct = 100.0%`, `scan_p99_ms <= 40.0 ms`.

### 7. Cross-Engine Python ↔ Rust Parity (`PYRS` — `pyrs_parity_pct`)
- **Definition:** Differential comparison of Python `HearthProbe-Py` (`hearthprobe.scan_bytes`) vs. Rust `hearth-probe` (`ProbeEngine::scan_bytes_detailed`) across the shared threat & benign-twin corpus (compiled & executed offline via `hearthav-lab:phase3` + KVM VM).
  - Measures agreement on positive threat detection (`detected == True`), benign clearance (`detected == False`), and fail-closed coverage gaps (`incomplete`) with zero Rust panics and `#![forbid(unsafe_code)]`.
- **Formula:** `100 * parity_matches / total_shared_cases`
- **Target:** `pyrs_parity_pct >= 95.0%` (`0` Rust panics/warnings).

### 8. Zero-Regression & Engineering Contract Gate (`ZREG` — `zreg_pass_pct`)
- **Definition:** Mandatory non-regression across all existing production tests and HearthAV modularity/doc gates:
  - `python3 HearthAV/tools/gen_docs.py --check` exits `0` (0 drift, 0 cycles, 0 unclassified files, 100% module docstrings, <= 2,000 LOC Py / <= 2,500 LOC Rust / < 300 LOC functions, 0 broken links)
  - 100% pass on `HearthAV/tests/scanning/`, `tests/audit_policy/`, `tests/docs/`, `tests/desktop_ui/`, `tests/setup/test_source_bundle.py`
  - 100% pass on Rust `cargo test --workspace --locked --offline` and `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked --offline`
- **Target:** `zreg_pass_pct = 100.0%`.

---

## Composite Headline Score (`overall_v5_score_pct`)

To provide a single honest executive rollup alongside individual KPI cards:
```text
overall_v5_score_pct = mean(
    detection_recall_pct,
    100.0 - benign_twin_fpr_pct,
    100.0 - real_os_fpr_pct,
    dcfi_context_pct,
    prcf_reliability_pct,
    moir_invariance_pct,
    frla_resilience_pct,
    pyrs_parity_pct,
)
```
Every hypothesis MUST be accepted ONLY if it meets its explicit numerical gates AND does not regress `benign_twin_fpr_pct`, `real_os_fpr_pct`, `frla_resilience_pct`, or `zreg_pass_pct`.
