# HearthAV Custom Scanner v5: Adversarially Verified Detection, Reliability, Context Fidelity, and Python–Rust Parity (Excluding ClamAV)

**Date:** December 25, 2026  
**Program:** HearthAV Security Research — Session 3 (`research/scanner-v5`)  
**Target Subsystems:** `scanning_engines` (`HearthAV/src/scanning/`, `HearthAV/core/crates/hearth-probe/`, `HearthAV/core/bins/hearth-scan-worker/`), `audit_policy_integrity` (`HearthAV/src/audit_policy/`), `desktop_ux` (`HearthAV/src/desktop_ui/`)  
**Strict Scope Boundary:** **100% Custom HearthAV Scanner Code — Strictly Excluding ClamAV** (`libclamav`, `hearth-engine`, `FreshClam`, `DailyEngine`, `DailyPatternEngine`)  
**Verification Environments:** Air-gapped Hardware KVM Guest (`hearthav-kvm-testvm:v1`, `Linux 6.8.0-163-generic`, `Python 3.12.3`, Landlock ABI v4, `-nic none`) & Offline Rust Lab (`hearthav-lab:phase3`, `rustc 1.95.0`, `--network none`, unprivileged `uid:gid`)  
**Final Independent Red-Team Disposition:** **UNCONDITIONAL `ACCEPT`** (`603 / 603` unique synthetic cases + `200` real KVM OS files + `112` real Ubuntu Mozilla CA certificates = `915` targets verified, `0` crashes, `0` Rust panics, `0` hangs `> 250 ms`)

---

## Abstract

Static security scanners frequently fail users in two distinct ways that compound one another: they silently miss or mis-sample real threats while false-positiving on routine developer workflows, and when they *do* emit an alert, they produce opaque one-line strings that omit provenance, blast radius, coverage limits, and actionable guidance. This paper presents the Session 3 scientific research and engineering program for **HearthAV Custom Scanner v5**, targeting exclusively HearthAV's custom static scanning and finding-explanation stack across Python (`HearthProbe-Py`, `scanner.inspect_static`, `hearthprobe_explain`, `audit_records`, `desktop_widgets`) and memory-safe Rust (`hearth-probe`, `#![forbid(unsafe_code)]`), with **ClamAV completely excluded**.

We define an **8-metric quantitative evaluation framework** (`DTR`, `FPR` across minimal-pair benign twins and real OS sweeps, `DCFI`, `PRCF`, `MOIR`, `FRLA` + `p99` latency SLA, `PYRS`, and `ZREG`) backed by a SHA-256 deduplicated **481-case benchmark corpus** (`10` threat families, `60` minimal-pair benign twins, `35` description/context fidelity checks, `30` reliability/coverage/determinism checks, `12` metamorphic clusters / `60` variants, `200` adversarial fuzz/ReDoS inputs, `186` Python↔Rust shared cases, and `200` real OS files). Measuring the unmodified custom scanner (`S3_C0_BASELINE`) exposed a **`75.68%` overall composite** marked by `25.71%` description/context fidelity, `46.67%` pipeline reliability, `74.00%` threat recall, `5.00%` benign-twin FPR, a `0.50%` real-OS FP on an Ubuntu Mozilla root CA certificate, a `268.9 ms` ReDoS hang, and `175.41 ms` KVM `p99` scan latency.

Through four parallel engineering streams (`H1`–`H6` + `H1b`), we raised the internal 481-case benchmark to **`100.00%`** with a **`5.3x` reduction in KVM `p99` latency** (`175.41 ms -> 32.91 ms`). Crucially, rather than declaring victory on internal benchmarks, we subjected the unified scanner to **three sequential rounds of Independent Read-Only Red-Team Law 5 Auditing** (`H7` 90 probes, `H9` 20 unseen probes, `H11`/`H11b` 12 unseen probes; strictly read-only over `HearthAV/`, programmatic `0` SHA-256 overlap at every round). Round 1 (`H7`) returned an honest **`REJECT`** (`18.75%` unseen recall, `58.33%` realistic benign-twin FPR, `68.42%` context/sanitization), uncovering **14 systemic architectural root-cause classes** — including PyTorch `model.eval()` / JS `regex.exec()` / docstring false positives, a trivial 2-byte ASN.1 bypass of PEM stripping, four ANSI/Pango/Unicode-Tag sanitization leaks, multi-language HTTP POST/IMDS/DNS blind spots, and RV64GC 16-bit compressed-instruction slicer desynchronization. Structural Blue-Team remediation (`H8a`/`H8b`, `H10`, `H11b`) followed by fresh unseen generalization verification elevated the system to **unconditional Red-Team `ACCEPT`**: **`100.00%`** across all **`603 / 603`** unique synthetic cases, **`0.00%`** FPR across `200` real OS files and `112` real Ubuntu CA certificates, **`37.99 ms`** KVM `inspect_static` `p99` (`26.97 ms` `HearthProbe-Py` `p99`), **`100.00%`** Python↔Rust parity with `0` panics, `0` `clippy`/`rustdoc` warnings across all 24 workspace crates, and **`1,585 / 1,585`** passing Python unit and integration tests.

---

## 1. Problem Statement & Strict ClamAV Exclusion Boundary

HearthAV's custom static inspection pipeline is responsible for catching threats that signature databases miss — staged script droppers, polyglots, archive credential bundles, ransomware loops, AI-agent prompt/tool hijacking, fileless memory loaders, and stripped raw-syscall ELF binaries — and translating those signals into safe, trustworthy, plain-English findings for desktop, CLI, and offline-rescue operators.

Prior to Session 3, operator experience and architectural inspection highlighted four coupled failure modes:

1. **Silent sampling & coverage failures:** `scanner.py:_samples()` capped archive reads at `512 KiB`, silently truncating benign and malicious `.zip`/`.tar.gz`/`.deb` archives (`> 512 KiB`) and collapsing diverse failure modes (ratio bombs, encrypted members, truncated streams, unsupported codecs, oversize archives) into a single opaque `PROBE_PARTIAL` string.
2. **Short-circuiting & opaque descriptions:** `scanner._static()` suppressed `HearthProbe` whenever any shallow `scanner._script_rules()` hit fired, dropping rich multi-threat findings, provenance chains, MITRE mappings, and blast-radius explanations, while mapping diverse threats to generic labels (`probe.capability`, `probe.unknown`) lacking actionable `RULE_GUIDANCE`.
3. **False positives on real developer/OS files:** Naive regexes (`\beval\b`, unstripped comments/docstrings, fixed-argv `subprocess`, benign local shell configs, copy-only encrypted backups, and ASN.1 DER certificates) fired false alarms on benign code and real Ubuntu system files.
4. **Cross-engine drift & tail latency:** `HearthProbe-Py` and the confined Rust `hearth-probe` engine diverged on container budgets, RISC-V64 binaries, and Stage 2/4B rules, while quadratic HTML-comment regex backtracking (`AGENT_COMMENT`, `_HTML_COMMENT_RE`) and un-gated regex scans caused `175+ ms` `p99` latency and `> 250 ms` hangs.

**Strict Exclusion Invariant:** Every benchmark harness, corpus evaluation, KVM VM job, Rust parity run, and Red-Team audit in this program explicitly excludes `libclamav`, `hearth-engine`, `FreshClam`, `DailyEngine`, and `DailyPatternEngine`. Every detection, precision, latency, and explanation metric measures **exclusively HearthAV's own custom code**.

---

## 2. The 8-Metric Evaluation Framework & 481-Case Benchmark Corpus

To replace anecdotal scanner evaluation with falsifiable, multi-dimensional engineering gates, we formalized 8 orthogonal metrics in [`DEFENSE_METRICS_SPEC.md`](../scanner_v5/DEFENSE_METRICS_SPEC.md) and built a deterministic, SHA-256 deduplicated **481-case corpus** (`corpus_sha256 = 350c852ed9e4645cf99858ff1cf6afe81f2c04bc1a05003f7730ff128f9295c4`, `0` duplicates, `0` RFC 2606 / RFC 5737 hygiene violations):

| Metric | Code | Definition & What It Prevents | Pass Gate |
| :--- | :---: | :--- | :---: |
| **1. Threat Detection Recall** | `DTR` | `100` inert threats across `10` Linux families (`10`/family): staged droppers, multi-layer obfuscation, cred theft/IMDS, persistence, ransomware/wipers, fileless/rootkits, containers/polyglots, supply-chain/AI-agent, ELF/eBPF/bytecode, and `>512 KiB` evasion/Stage 4B ML. Requires *both* `hearthprobe.scan_bytes` (`>= min_tier`) and `scanner.inspect_static`. | `>= 98.0%` |
| **2a. Minimal-Pair Benign-Twin FPR** | `FPR-Twin` | `60` realistic benign developer, admin, CI, archive, cert, and documentation twins crafted to mirror threat surface syntax without malicious intent. | `<= 1.0%` |
| **2b. Live KVM Real-OS Sweep FPR** | `FPR-OS` | Read-only sweep of `200` real Ubuntu guest files (`/usr/bin`, `/usr/lib`, `/etc`, `/usr/share/ca-certificates`, Python stdlib) inside the KVM VM. | `<= 0.5%` |
| **3. Description & Context Fidelity** | `DCFI` | `35` end-to-end checks across 5 invariants: anti-short-circuit multi-threat disclosure (`6`), display/audit anti-injection (`5`), multi-layer provenance (`6`), specific rule/guidance/UI mapping (`12`), and structured explanation completeness (`6`). | `>= 98.0%` |
| **4. Pipeline Reliability & Coverage** | `PRCF` | `30` checks: valid ordinary files/archives (`16`, zero spurious limits/FPs), hostile malformed/bomb/encrypted/deep/codec containers (`10`, specific fail-closed coverage reason — never opaque `PROBE_PARTIAL`), and strict multi-run determinism (`4` groups / `20` files). | `>= 99.0%` |
| **5. Metamorphic & Obfuscation Invariance** | `MOIR` | `12` threat clusters × `5` semantic-preserving mutations (`60` variants: quoting, splitting, layering, whitespace, variable renaming). Cluster passes iff *all 5* variants detect and preserve threat-family attribution. | `>= 96.0%` |
| **6. Fuzz Resilience & Latency SLA** | `FRLA` | `200` adversarial parser-stress/ReDoS/truncated/polyglot fuzz inputs (`0` crashes, `0` Rust panics, `0` hangs `> 250 ms`) + KVM VM `inspect_static` `p99 <= 40.0 ms`. | `100%` & `<= 40 ms` |
| **7. Python ↔ Rust Cross-Engine Parity** | `PYRS` | Exact `detected` (and `incomplete` on coverage cases) agreement across all `186` shared corpus cases between Python `hearthprobe` and Rust `hearth-probe` (`#![forbid(unsafe_code)]`, `0` panics). | `>= 95.0%` |
| **8. Zero-Regression Engineering Gate** | `ZREG` | `gen_docs.py --check` (`0` drift/cycles/broken links, Python `<= 2,000 LOC`, funcs `< 300 LOC`, Rust `<= 2,500 LOC`), full Python unit suites, offline Rust `cargo test` + `clippy -D warnings` + `RUSTDOCFLAGS="-D warnings" cargo doc`. | `100%` |

---

## 3. Baseline Failure Anatomy (`S3_C0_BASELINE`)

Executing the unmodified custom scanner (`main` @ `ee6bde2`) inside the KVM VM and offline Rust lab yielded an overall composite score of **`75.68%`**, quantitatively confirming the user's diagnosis:

- **Context & Explanations (`DCFI = 25.71%`, `9/35`):** `scanner._static()` short-circuited `HearthProbe` whenever `scanner._script_rules()` matched; `hearthprobe` lacked structured explanations, provenance extraction, blast-radius scoping, and granular `probe.*` rule labels; hostile Pango/ANSI/BiDi member names leaked unsanitized into signal details.
- **Pipeline Reliability (`PRCF = 46.67%`, `14/30`):** Valid `> 512 KiB` `.zip`/`.tar.gz`/`.tar.zst`/`.deb` archives failed with spurious truncation limits (`512 KiB` cap in `scanner._samples()` and `hearthprobe_archive_formats.py`); all hostile container limits collapsed to bare `PROBE_PARTIAL`.
- **Detection & Invariance (`DTR = 74.00%`, `MOIR = 66.67%`):** Missed multi-language droppers (Node `.mjs`, Perl, Ruby, PHP, Lua), CLI ransomware/snapshot wipers, `ctypes` mmap/ptrace/Perl `syscall(319)` fileless loaders, DNS SSH exfil, PAM/Git/APT/MCP persistence, RISC-V64 ELFs, and `> 512 KiB` archives.
- **False Positives & Latency (`Twin FPR = 5.00%`, `OS FPR = 0.50%`, `static_p99 = 175.41 ms`, `FRLA = 99.50%`):** Flagged real Ubuntu certificate `Telia_RSA_TLS_Root_CA_v2.crt` via spurious XOR-crib matching on DER base64; flagged commented-out Python examples, defensive Markdown prose, and benign fixed-argv `subprocess.run`; suffered a **`268.9 ms` ReDoS hang** on `FRLA_103` (`fuzz_redos_103.md`) due to quadratic `<!-- ... -->` regex backtracking.

---

## 4. Multi-Stream Architectural Remediation (`H1`–`H6` + `H1b`)

Before executing code changes, we froze 11 granular `probe.*` review labels (`PROBE_CRED_EXFIL`, `PROBE_DNS_EXFIL`, `PROBE_RANSOMWARE`, `PROBE_REVERSE_SHELL`, `PROBE_FILELESS`, `PROBE_ROOTKIT`, `PROBE_PERSISTENCE`, `PROBE_SUPPLY_CHAIN`, `PROBE_AGENT_HIJACK`, `PROBE_EBPF_IMPLANT`, `PROBE_ARCHIVE_TRAVERSAL`) and 5 specific `coverage.*` labels (`PROBE_BOMB`, `PROBE_CORRUPT`, `PROBE_DEPTH`, `PROBE_CODEC`, `PROBE_OVERSIZE`) in `HearthAV/src/scanning/inspection.py` (`409a47e`), preserving full backward compatibility with all legacy labels.

Four parallel engineering streams then executed against falsifiable hypotheses:

1. **Stream C (`H5` — Structured Explanation, Provenance & UX Context, `99ee219`):**
   - Authored pure Layer-1 module `HearthAV/src/scanning/hearthprobe_explain.py` (`1,360 LOC`, zero GTK/systemd/I/O) providing `sanitize_display_text()`, `SIGNAL_CATALOG` (mapping every Stage 0–4B signal to plain-English summaries, MITRE ATT&CK techniques, blast-radius domains/reversibility/privilege/persistence scopes, and concrete operator next steps), `extract_provenance()` (tracing container/member/codec unwrap chains), `explain_coverage_limits()`, `explain_scan_result()`, and `map_review_reasons()`.
   - Wired full `RULE_GUIDANCE` and urgent triage priority into `audit_records.py`, added `HearthProbe analysis` evidence attribution and tailored intent questions in `desktop_widgets.py`, and registered `hearthprobe_explain.py` across `subsystems.json`, `guard.py` (`SOURCES` & `SHELL_MODULES`), `recovery.py` (`RUNTIME`), and pre-lockdown preload in `hearthshell_sandbox_worker.py`.
2. **Stream A (`H1` / `H2` — Pipeline Reliability & Shallow FP Hardening, `d7adcc6`):**
   - Raised `ARCHIVE_BUDGET` to `4 MiB` in `scanner._samples()`, eliminated short-circuit suppression in `scanner._static()` (fusing shallow + deep findings while deduplicating redundant labels), linearized `_has_agent_comment()` to strict $O(n)$ (`811 ms -> 2.1 ms`), mapped machine limits to contextual coverage constants via `_map_probe_limits()`, and added bounded language-aware comment stripping, Markdown prose guards, and dynamic `subprocess` verification.
3. **Stream B (`H3` / `H4` — Deep HearthProbe Engine & Latency, `f772f69`):**
   - Separated compressed container stream caps (`MAX_CONTAINER_STREAM_BYTES = 4 MiB`, `MAX_TOTAL_EXTRACTED = 8 MiB`) from leaf-member caps (`512 KiB`) while preserving strict `100:1` zip/gzip/zstd bomb fail-closed guards; replaced quadratic `_HTML_COMMENT_RE` with $O(n)$ `_iter_html_comments()` (fixing `FRLA_103` from `268.9 ms -> 8.6 ms`); added opaque binary fast-skip, verified PEM cert handling (`0/200` real-OS FPs), container display sanitization, multi-language droppers, ransomware/wipers, fileless/rootkits, RISC-V64 (`EM_RISCV = 243`) `ecall` slicing, and Stage 4B ML calibration.
4. **Coordinator (`H1b` — Corroboration & Sub-40 ms KVM Latency, `bd8504b`):**
   - Added Stage 0→Stage 4 corroboration of `>= 2` private credential families paired with a `T3+` extracted member threat (`archive.private_stores_v2`, closing `DCFI` to `35/35 = 100%`).
   - Profiled the remaining KVM `p99` tail (`53.9 ms` on `BEN_F10_005` & `BEN_F10_001`) and implemented four mathematically sound zero-FN optimizations: AVX2 `memchr`-backed character-set pre-gating across all 127 ACG pattern anchors in `hearthprobe_acg.py` (**4.1–5.4× faster**), bounded comment-range slicing in `scanner._strip_script_comments()`, pre-compiled wrapped-base64 newline pre-checking (`_WRAPPED_RUN`) and failed-token caching in `inspection.py`, and direct literal `SECRETS`/`PERSIST` pre-filters in `scanner.py` — dropping KVM `static_p99` to **`32.91 ms`** (`hp_p99 = 23.64 ms`).
5. **Stream D (`H6` — Rust `hearth-probe` Parity, `47fb67b`):**
   - Ported all v5 Stage 0–4B capabilities (including `EM_RISCV = 243` backward slicing, `4 MiB` container wrapper caps, PEM DER validation, multi-language ACG rules, and Stage 4B ML calibration) across 15 files under `HearthAV/core/crates/hearth-probe/src/`, closing all 32 parity divergences (`PYRS 82.80% -> 100.00%`, `186/186`, `0` panics, `0` `clippy`/`rustdoc` warnings, `#![forbid(unsafe_code)]`).

At milestone `S3_C2_UNIFIED_PY_RS`, the unified Python + Rust scanner reached **`100.00%`** across all 8 metrics on the internal 481-case corpus.

---

## 5. Adversarial Generalization Testing — Three Rounds of Independent Read-Only Red-Team Law 5 Auditing

A central tenet of HearthAV's scientific methodology (**Law 1, Law 2, Law 5**) is that a `100.00%` score on an internal corpus **never** establishes generalization. We therefore dispatched independent adversarial auditors with **strict read-only authority over `HearthAV/`** (enforced via `git diff --name-only <base>..HEAD -- HearthAV/ == empty`) and **programmatic SHA-256 disjointness** across three iterative verification rounds:

### 5.1 Round 1 — H7 Adversarial Wargame (`87314ef`, 90 Probes, `0 / 481` Overlap): Honest `REJECT`

Despite `S3_C2_UNIFIED_PY_RS`'s `100.00%` internal score, the Independent Red-Team Reviewer broke **4 of 5 strict generalization gates** on 90 brand-new unseen probes:
- **Suite A (Unseen Evasions):** **`18.75%`** (`6/32` unified; PyHP `18.75%`, Static `37.50%`, Rust `21.88%`)
- **Suite B (Realistic Benign Twins):** **`58.33%` FPR** (`14/24` unified; PyHP `41.67%`, Static `58.33%`, Rust `50.00%`)
- **Suite C (Context, Provenance, Coverage & Anti-Injection):** **`68.42%`** (`13/19`)
- **Suite D (Parser Stress, ReDoS & Fuzz):** **`100.00%`** (`15/15`, `0` crashes/panics/hangs)
- **Suite E (Py↔Rust Parity):** **`94.44%`** (`85/90`, `5` hard verdict diffs + `1` corroboration diff)

The audit isolated **14 systemic root-cause classes** (`REDTEAM_AUDIT_REPORT_V5.md`):
- **Evasion Blind Spots (`RC-A1`–`RC-A7`):** unaliased `import builtins` & `importlib.import_module` reflection + `lzma`/`bz2`/`gzip`; reversed-string crib gate dropping reversed base64/hex & missing POSIX inline quote (`c'u'r'l`) / backslash (`b\a\s\h`) unquoting; **H3 PEM stripper trivially bypassed by prepending 2-byte ASN.1 `0x30 <len>`** (`RT_A07`); missing multi-language HTTP POST (`http.client`, Perl `HTTP::Tiny`, PHP `CURLOPT_POST`, Ruby `Net::HTTP::Post`, Lua `socket.http`) & PowerShell `HttpClient` / `[scriptblock]::Create`; missing `socket.gethostbyname*` DNS exfil, Azure/ECS/numeric-IPv4 IMDS, GNOME Keyring/`kwallet`, `.config/gh/hosts`/`.azure/`/`curl --json`, and `| nc`; multi-line `.bashrc`/`.zshrc` writes, standalone `ld.so.preload`/`.service`/`CMakeLists.txt`, npm `prepare`, MCP `/usr/bin/env`, Cursor `.mdc`; `from ctypes import CDLL`, `os.scandir`+`shutil.move`, ELF `{memfd_create, execve}`, and RV64GC 4-byte stride desync on 16-bit RVC instructions (`c.nop`).
- **Benign-Twin FP Factories (`RC-B1`–`RC-B3`):** PyTorch `model.eval()` & JS `regex.exec()` attribute calls, `def eval(self):` declarations, and Python triple-quoted docstrings; fixed-argv `subprocess.run(cmd)` & `['python3', '-m', 'unittest']`; unstripped `//` comments in Rust `build.rs`; benign `Makefile` `curl -o`; quoted `unittest` WAF fixtures; defensive `CLAUDE.md` & SOC IR Markdown fenced ```` ```bash ```` runbooks; local `export PATH` appends to `~/.bashrc`; benign Ansible `systemctl --user enable`; copy-only encrypted backups with zero delete/overwrite; and `os.path.exists('~/.netrc')` boolean checks.
- **Context & Sanitization Leaks (`RC-C1`–`RC-C3`):** unescaped `&` / XML numeric entities (`&#60;span&#62;`); ECMA-48 DCS/APC/8-bit C1 CSI (`\x9b`)/unterminated OSC payload leaks; raw Unicode Tag (`U+E0041`), Word Joiner (`U+2060`), and Soft Hyphen (`U+00AD`) leaks; raw Pango `<span` in `audit_records.record(details=True)`; `]` inside member names truncating provenance; and valid `> 4 MiB` archives collapsing to opaque `coverage.probe`.
- **Cross-Engine Parity (`RC-E1`):** Node `vm.runInThisContext`, `ld.so.preload`, `CMakeLists.txt`, `pyproject.toml`, `CLAUDE.md`, and H1b `archive.private_stores_v2` corroboration.

### 5.2 Parallel Blue-Team Root-Cause Remediation (`H8a` `9e142d7` & `H8b` `d9785e8`)

Two parallel Blue-Team engineers with disjoint ownership (`H8a` Python/Pipeline/Context, `H8b` Rust `hearth-probe`) fixed all 14 root-cause classes structurally rather than patching individual probes — including full nested X.509 ASN.1 DER structural verification (`SEQUENCE { TBSCertificate SEQUENCE, AlgorithmIdentifier SEQUENCE { OID }, BIT STRING }`) disabled inside executable scripts/decoders, full $O(n)$ ECMA-48 7-bit/8-bit CSI/OSC/DCS/SOS/PM/APC stripping, idempotent `&(?!(?:amp|lt|gt);)` escaping, Unicode Tag/Word-Joiner/Soft-Hyphen neutralization, percent-escaped virtual member brackets, general POSIX `inet_aton` numeric/hex/octal IMDS parsing, structural Python module/class/def docstring stripping, C/Rust/JS `//` & `/* */` comment stripping, in-place vs. copy-only backup discrimination, and dual-phase 16-bit RVC / 32-bit RV64GC reachability-DP slicing. Post-remediation (`S3_C4_BLUE_HARDENED`), the 481-case corpus held `100.00%` (`static_p99 = 37.64 ms`) and the 90-probe H7 suite jumped to **`90 / 90` (`100.0%`)** with `0` parity diffs.

### 5.3 Round 2 — H9 Law 5 Generalization Audit (`064768d`, 20 Unseen Probes, `0 / 571` Overlap) & `H10` Closure (`53e75db`)

Testing 20 brand-new unseen probes exercising the same 14 classes via different syntax, languages, and container formats proved **10 / 14 classes generalized cleanly on the first attempt** (`Rust 10/10` unseen recall, `100%` stress, `100%` `GEN_17` sanitization/provenance, `100%` `GEN_18` `.tar.gz` oversize coverage), while honestly issuing **`REJECT`** to isolate **5 surgical residual defects**:
1. `GEN_02`: Python Stage 1 ran POSIX shell word-unquoting only on depth-0 seed slices, skipping decoded child layers (`reversed` -> `b64_bz2`); Rust caught it (`T4`).
2. `GEN_13`: Literal `subprocess` anywhere in a `pytest` WAF test disabled quoted test-literal suppression even for safe fixed-argv `subprocess.run(['python3', '-m', 'pytest', '-q'])`.
3. `GEN_14`: Existence-check guards were applied to direct credential paths but omitted from the adjacent `dyn_path` assembly branch (`Path.home().joinpath('.aws', 'credentials').exists()`).
4. `GEN_15`: `inspection.has_inplace_crypto_rewrite()` fell back to `True` on `Path(entry.path).read_bytes()` + `(vault / f'{entry.name}.bak').write_bytes(...)`.
5. `GEN_19`: Corroborated `archive.private_stores_v2` (`7.5`) fused to `8.4` (`0.1` shy of `T4 >= 8.5`).

`H10` (`53e75db`) closed all 5 residuals structurally across Python and Rust (`481/481 + 90/90 + 20/20 = 100.0%`, `static_p99 = 36.68 ms`).

### 5.4 Round 3 — H11/H11b Final Sign-Off (`8806aff` -> `341ad12` -> `7cf111e`, 12 Unseen Probes): Unconditional `ACCEPT`

A final independent read-only auditor tested 10 brand-new post-H10 unseen probes (`GEN_21`–`GEN_30`, `0 / 591` overlap): `9 / 10` passed unanimously (`0%` FPR, `100%` sanitization/provenance/coverage/stress/parity), and **`GEN_24`** caught one surgical mirror omission (`REVISE`): `H10` had added `Path(<expr>)` in-place target tracking to `inspection.py` (so `inspect_static` caught `GEN_24`), but not to Python `hearthprobe_acg_rules.py` or Rust `stage2/rules.rs`.

`H11b` (`341ad12`) mirrored balanced `Path(<expr>)`, parenthesized receiver, and cross-API `open(<expr>)` in-place target matching into both Python and Rust Stage 2. The Independent Red-Team Final Sign-Off Auditor then verified all 10 probes *plus* **2 brand-new unseen post-H11b probes** (`GEN_31` cross-API `open(entry.path, 'rb')` + `Path(entry.path).write_bytes()`, and `GEN_32` copy-only `Path(src_item).read_bytes()` -> `(archive_dir / ...).write_bytes()`, `0 / 601` SHA-256 overlap), issuing an **UNCONDITIONAL `ACCEPT` (`12 / 12` = `100.0%`, `603 / 603` cumulative verified)**.

---

## 6. Latency & Systems Engineering

Adding deep Stage 0–4B detection, structured explanations, and anti-short-circuit fusion initially risked breaching desktop responsiveness budgets. By profiling exact KVM VM tail cases (`BEN_F10_005` `573 KiB` Python lookup table, `BEN_F10_001` `615 KiB` 6-member text ZIP, `FRLA_103` `64 KiB` unclosed HTML comment fuzz), we achieved a **4.62× reduction in KVM `inspect_static` `p99` latency** (`175.41 ms -> 37.99 ms`) and an **8.1× reduction in `HearthProbe-Py` `p99` (`218.85 ms -> 26.97 ms`)**:

- **O(n) Comment & Tag Parsers:** Replaced backtracking regexes (`AGENT_COMMENT`, `_HTML_COMMENT_RE`) with strict linear-scan `find()` loops (`FRLA_103`: `268.9 ms -> 8.6 ms`).
- **AVX2 `memchr` Character-Set Prefiltering (`hearthprobe_acg.py`):** Computing a `frozenset` of present anchor characters via single-character `ch in txt_low` (`memchr`) once per `>= 4 KiB` view skips `85–90%` of the 127 ACG pattern anchor scans in `30 ns` with mathematical soundness ($\text{anchor} \in s \implies \text{set}(\text{anchor}) \subseteq \text{set}(s)$), cutting large-text ACG time by **4.1–5.4×**.
- **Bounded Comment-Span Stripping & Literal Pre-Filters:** Slicing comment regexes to `rfind(marker)` line boundaries, adding `_WRAPPED_RUN` pre-checking before `_MULTILINE_B64`, caching failed decode tokens, skipping raw container Stage 1–4 scans after Stage 0 extraction, and opaque binary fast-skipping keep `static_p50 = 0.445 ms`, `static_p95 = 10.99 ms`, `static_p99 = 37.99 ms`, and Rust `hearth-probe` `p99 <= 42.1 ms` across all stress tests.

---

## 7. Cross-Engine Python ↔ Rust Parity & Memory Safety

HearthAV runs Python `HearthProbe-Py` in desktop/offline contexts and Rust `hearth-probe` inside the kernel-confined `hearth-scan-worker` daemon. Session 3 enforced strict semantic convergence across both engines:
- **100.00% Cross-Engine Agreement:** `186 / 186` internal corpus shared cases + `90 / 90` H7 wargame + `20 / 20` H9 unseen + `12 / 12` H11/H11b unseen = **`308 / 308` (`100.00%`) cross-engine parity with `0` verdict diffs and `0` Rust panics**.
- **Memory & Lint Safety:** `#![forbid(unsafe_code)]`, `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]`, `42 / 42` `hearth-probe` & `hearth-scan-worker` cargo tests passing offline, `0` `clippy -D warnings` diagnostics, `0` `RUSTDOCFLAGS="-D warnings" cargo doc` warnings across all 24 workspace crates, and every `.rs` file strictly `<= 2,500 LOC`.

---

## 8. Final Quantitative Verification Matrix (`S3_C5_FINAL_VERIFIED` @ `341ad12` / `e322e4f`)

| Verification Suite | Environment | Cases | Result | Latency / Safety |
| :--- | :--- | :---: | :---: | :--- |
| **Internal v5 Corpus (`scanner_v5_corpus.json`)** | KVM VM + Rust Docker | `481` (+ `200` OS) | **`100.00%`** (`DTR 100%`, `Twin 0%`, `OS 0%`, `DCFI 100%`, `PRCF 100%`, `MOIR 100%`, `FRLA 100%`, `PYRS 100%`) | `static p99 = 37.99 ms`, `hp p99 = 26.97 ms`, `0` panics |
| **H7 Independent Red-Team Wargame** | KVM VM + Rust Docker | `90` (`0/481` overlap) | **`100.00%` ACCEPT** (`A=32/32`, `B=0/24 FP`, `C=19/19`, `D=15/15`, `E=90/90`) | `hp_max = 33.4 ms`, `static_max = 84.4 ms`, `0` panics |
| **H9 Independent Law 5 Generalization** | KVM VM + Rust Docker | `20` (`0/571` overlap) | **`100.00%` ACCEPT** (`A=10/10`, `B=0/6 FP`, `C=3/3`, `D=1/1`, `E=20/20`) | `hp_max = 49.4 ms`, `static_max = 108.6 ms`, `0` panics |
| **H11/H11b Independent Final Sign-Off** | KVM VM + Rust Docker | `12` (`0/591`, `0/601`) | **`100.00%` UNCONDITIONAL ACCEPT** (`A=6/6`, `B=0/4 FP`, `C=1/1`, `D=1/1`, `E=12/12`) | `hp_max = 124.3 ms`, `static_max = 34.0 ms`, `Rust max = 20.0 ms` |
| **Real Ubuntu Mozilla CA Certificates** | Offline Rust Docker | `112` | **`0 / 112` FPs (`0.00%`)** | `0` panics, `0` errors |
| **Python Unit & Integration Suites** | Host Python 3 | `1,585` | **`1,585 / 1,585` PASS** (`scanning` 200, `docs` 31, `setup` 309, `desktop_ui` 159, `hearthshell` 263, `monitoring` 525, `offline_rescue+audit_policy` 98) | `0` failures, `0` errors |
| **Rust `hearth-probe` & `hearth-scan-worker`** | Offline Rust Docker | `42` tests / `24` crates | **`42 / 42` PASS**, `0` clippy warnings, `0` rustdoc warnings | `#![forbid(unsafe_code)]`, all `.rs <= 2,500 LOC` |
| **Documentation & Modularity Ratchets** | `gen_docs.py --check` | `141` py / `24` rs / `27` units | **EXIT 0** (`3,106` local markdown links verified, `0` broken, `0` cycles) | All `.py <= 2,000 LOC`, funcs `< 300 LOC` |

---

## 9. Threats to Validity & Honest Operational Scope

1. **Synthetic vs. Wild Adversarial Distribution:** Although all 122 independent Red-Team probes (`H7` + `H9` + `H11`/`H11b`) were crafted by read-only auditors with strict SHA-256 disjointness and high realism across 10+ languages and binary formats, synthetic fixtures cannot enumerate every novel obfuscator, custom packer, or polymorphic binary deployed in the wild. Our `100.00%` score certifies structural resilience across the evaluated threat and benign-twin space, *not* universal immunity against unseen wild malware.
2. **Static Analysis Ceiling:** Deeply encrypted payloads with out-of-band keys (e.g., fetched at runtime over TLS from a compromised server) and packed native binaries with anti-disassembly obfuscation remain fundamentally outside pure static analysis; HearthAV defends against them in depth via `HearthShell` confinement, eBPF runtime enforcement (`hearth-fusion` / `HearthWall`), and offline rescue cross-view auditing (`HearthBoot`).
3. **Desktop UI & Packaging Evolution:** `hearthprobe_explain.py` is registered in all shipping manifests (`guard.py`, `recovery.py`, `hearthshell_sandbox_worker.py`, `subsystems.json`) and verified by `tests/setup` (`309/309`), `tests/desktop_ui` (`159/159`), and `tests/hearthshell` (`263/263`). Any future downstream UI redesign should continue consuming `sanitize_display_text()` / `explanation` fields rather than parsing raw signal strings.

---

## 10. Reproducibility & Audit Trail

All raw JSON benchmark artifacts, KVM VM runners, Rust parity harnesses, Red-Team wargames, and live tracker state are versioned under [`research/scanner_v5/`](../scanner_v5/):

```sh
# 1. Run full 481-case corpus + 200 real OS files in air-gapped KVM VM (Excl. ClamAV)
python3 research/scanner_v5/corpus/rust_parity_eval.py --output /tmp/rust_parity.json
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py exec --out-dir /tmp/v5_out --timeout 240 \
  --cmd "python3 research/scanner_v5/corpus/scanner_benchmark_runner.py --cycle-id S3_REPRO --rust-parity-json research/scanner_v5/reports/s3_c5_h11b_final/rust_parity.json --output /out/v5.json"

# 2. Run Independent Red-Team suites (90 H7 + 20 H9 + 12 H11/H11b = 122 unseen probes)
python3 HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py exec --out-dir /tmp/rt_out --timeout 240 \
  --cmd "python3 research/scanner_v5/redteam/redteam_wargame_v5.py --run-python --out /out/h7_py.json && python3 research/scanner_v5/redteam/redteam_generalization_v5.py --run-python --out /out/h9_py.json && python3 research/scanner_v5/redteam/redteam_final_signoff_v5.py --run-python --out /out/h11_py.json"

# 3. Verify documentation, modularity budgets & Rust safety gates
python3 HearthAV/tools/gen_docs.py --check
docker run --rm --network none -u "$(id -u):$(id -g)" -v "$(pwd)/HearthAV/core:/work/core:ro" \
  -v "$HOME/.cargo:/cargo:ro" -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/tmp/t_repro \
  -e RUSTDOCFLAGS="-D warnings" -w /work/core hearthav-lab:phase3 \
  bash -c "cargo test -p hearth-probe -p hearth-scan-worker --locked --offline && cargo clippy -p hearth-probe --all-targets --locked --offline -- -D warnings && cargo doc --workspace --no-deps --locked --offline"
```
