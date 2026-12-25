# HearthAV Next-Generation Security Research — Final Master Monograph (Rounds 0–5)

**Program:** HearthAV Next-Generation R&D (Red-Team vs. Blue-Team Scientific Co-Evolution)  
**Executive Scientific Research Director:** HearthAV Blue-Team Architecture Division  
**Program Completion (UTC):** `2026-12-19T03:06:00Z`  
**Final Program Status:** **ROUND 5 COMPLETE — PROGRAM CONCLUDED**  
- **Static & Binary Detection (`v5_scale`: 2,693 Files / 501.32 MiB / 2,500 Real Linux OS Files):** Standalone zero-unsafe Rust **`hearth-probe-rs v3`** (`100.00%` [`129/129`] TPR, `0/2,500` real-OS FPR [**`0.1198%`** 95% Clopper-Pearson UCB], `304.92 MB/s` E2E / `345.32 MiB/s` internal, `2.11 ms` p95, `46.67 MiB` RSS) & **Production Landlock+seccomp `HearthAV/core/bins/hearth-scan-worker`** (`99.22%` [`128/129`] content-only / **`100.00%` combined production TPR**, `1/2,500` [`0.04%`, **`0.1896%` < 0.20%** 95% UCB] real-OS FPR, `157.56 MB/s`, `4.04 ms` p95, `58.85 MiB` RSS, `0` respawns) vs. `ClamAV 1.5.5` (`0.00%` [`0/91`] TPR, `4.27 MB/s`, `980.11 MiB` RSS, `10.75 s` cold start).  
- **Blind Out-of-Distribution Zero-Shot Generalization Trajectory:** **`0.00%` (`0/20`, W2) → `5.56%` (`1/18`, W3) → `75.00%` (`15/20`, W4, `0/6` lookalike FPR, `2.36 ms` fuzz max)** prior to any Wave 4 adaptation.  
- **Runtime APT Fusion, Adversarial ML, Kernel/Firewall, Response & Fire-and-Forget Defense:** `hearth-fusion` APT Red-Team **`0/5 → 5/5` (`100%`)** (`0` extra FPs on 128k-record replay; Markov separation `-0.719 → +21.075 nats`); `adaptive.py` Adversarial ML **`0% → 100%`** post-attack TPR across saturation/boiling-frog/DoS/stealth (`0/500` benign FPR, thresholds strictly `< 0.35`); production `sensor.bpf.c` IA32 + `net_lsm.bpf.c` TFO + `response.py` `SIGSTOP`-retention + `hearthd.service` landed; `HearthGate` 10k-device-day / 250-APT sim **`0` $\mathcal{E}_{\text{sys}}$ lockouts**, **`0.9154 < 1.0`** 95% Poisson UCB, **`100%`** pre-exec containment.  
- **Repository Regression & Safety Gate:** **`755 / 755` automated tests PASS** (`595` Python + `160` full Rust workspace across all 17 crates/binaries, `7` QEMU/env ignored), **`0` compiler/clippy warnings (`-D warnings`)**, `#![forbid(unsafe_code)]` enforced on `hearth-probe` (`14,125` SLOC) and `hearth-fusion`.  
- **Hypothesis Scorecard (`H1–H18`):** **`13 / 18` Confirmed**, **`5 / 18` Partially Confirmed (Production Code Landed; QEMU/Daemon/Field-Pilot Remaining)**, **`0` Open**, **`0` Falsified**.

---

## 1. Mission, Scientific Protocol & Primary Report Index

This R&D program set out to prove that an **offline, zero-cloud, zero-telemetry Linux security architecture** can decisively surpass ClamAV and legacy signature-based antivirus engines while operating as a **fire-and-forget, zero-lockout autonomous defender** resilient against adversaries up to nation-state APTs. Every round followed a strict adversarial co-evolution protocol:
1. **Falsifiable Hypotheses (`H1–H18`) & Benign-Synthetic Red-Team Corpora:** Zero weaponized malware, zero external network traffic, and zero untrusted code execution. All 129 synthetic adversarial specimens across 4 independent Red-Team waves model real-world evasion mechanisms and are evaluated alongside 40 adversarial benign lookalikes, **2,500 real Linux OS files**, 24 parser-DoS fuzz fixtures, 5 live-ABI `hearth-fusion` APT campaigns, 4 `adaptive.py` adversarial ML suites, and a 10,000-device-day HearthGate simulation.
2. **Hard Multi-Dimensional Acceptance Gates:** No TPR gain is accepted without strict bounds on real-OS FPR (exact Clopper-Pearson 95% UCB `< 0.20%`), latency (`p50`/`p95`/`p99`), peak RSS, cold start, parser-DoS fuzz stability (`0` crashes/`0` hangs), and zero regression across the full HearthAV test suite.

**Complete Program Report & Artifact Index:**
- **Codebase Audits (Round 0):** [audit_static_scan.md](file:///home/self/Repo/Security/HearthAV%20Research%201/research/reports/audit_static_scan.md) | [audit_binary_runtime.md](file:///home/self/Repo/Security/HearthAV%20Research%201/research/reports/audit_binary_runtime.md) | [audit_fusion_intrusion.md](file:///home/self/Repo/Security/HearthAV%20Research%201/research/reports/audit_fusion_intrusion.md) | [audit_fire_and_forget.md](file:///home/self/Repo/Security/HearthAV%20Research%201/research/reports/audit_fire_and_forget.md)
- **Architecture Specification:** [hearthprobe_architecture.md](file:///home/self/Repo/Security/HearthAV%20Research%201/research/reports/hearthprobe_architecture.md)
- **Round-by-Round Scientific Evaluations:**
  - Round 0 Baseline (`405` files): [round_00_baseline.md](file:///home/self/Repo/Security/HearthAV%20Research%201/research/reports/round_00_baseline.md)
  - Round 1 `HearthProbe-Py v1` + Wave 2 Red-Team: [round_01_hearthprobe_py.md](file:///home/self/Repo/Security/HearthAV%20Research%201/research/reports/round_01_hearthprobe_py.md)
  - Round 2 `HearthProbe-Py v2` + `hearth-probe-rs v1` + Wave 3 Red-Team: [round_02_binary_rust_probe.md](file:///home/self/Repo/Security/HearthAV%20Research%201/research/reports/round_02_binary_rust_probe.md)
  - Round 3 Unknown-Threat Detection, 1,000-OS Scale & Stage Ablation: [round_03_unknown_threats_1000os.md](file:///home/self/Repo/Security/HearthAV%20Research%201/research/reports/round_03_unknown_threats_1000os.md)
  - Round 4 APT Fusion Hardening, Adversarial ML, Kernel/Response Fixes & HearthGate Sim: [round_04_apt_fusion_fireandforget.md](file:///home/self/Repo/Security/HearthAV%20Research%201/research/reports/round_04_apt_fusion_fireandforget.md)
  - **Round 5 Blind Wave 4 Zero-Shot, Production `hearth-scan-worker` Integration & 2,693-File / 2,500-OS Scale:** [round_05_prod_integration_2500os.md](file:///home/self/Repo/Security/HearthAV%20Research%201/research/reports/round_05_prod_integration_2500os.md)

---

## 2. Rounds 0–5 Red-Team vs. Blue-Team Co-Evolution Trajectory

### 2.1 Master Static & Binary Evolution Table (`405 → 435 → 1,163 → 2,693` Files / `2,500` Real Linux OS)

| Round | Engine | Corpus (`Bytes`) | Overall TPR | W1 / W2 / W3 / W4 | Tier 4 APT | Lookalike FPR | Real OS FPR (95% UCB) | p50 / p95 / p99 (ms) | Throughput (MB/s) | Cold Start | Peak RSS (MiB) | Fuzz (`max ms`) |
| :-: | :--- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| **0** | `ClamAV 1.5.5` (DB 28214–15) | 435f (`35.2 MiB`) | `0.00%` (`0/91`) | `0` / `0` / — / — | `0.0%` (`0/33`) | `0.00%` (`0/28`) | `0.00%` (`0/300`, `0.99%`) | `9.25 / 37.59 / 141.98` | `4.27` | `10.75 s` | `980.11` | PASS (`1266.5`) |
| **0** | `hearthav_static` (legacy Py) | 435f (`35.2 MiB`) | `17.58%` (`16/91`) | `14` / `2` / — / — | `3.0%` (`1/33`) | `0.00%` (`0/28`) | `0.33%` (`1/300`, `1.57%`) | `0.59 / 12.56 / 46.46` | `24.08` | `31.0 ms` | `43.97` | PASS (`67.6`) |
| **0** | `hearth_scan_worker` (legacy YARA) | 435f (`35.2 MiB`) | `14.29%` (`13/91`) | `12` / `1` / — / — | `3.0%` (`1/33`) | `7.14%` (`2/28`) | `0.67%` (`2/300`, `2.08%`) | `0.08 / 0.65 / 3.11` | `236.19` | `16.7 ms` | `29.01` | PASS (`2.0`) |
| **1** | `HearthProbe-Py v1` | 405f (+W2 blind) | `100%` R0 / `78.0%` R0+W2 | `71` / `0` / — / — | `63.6%` (`21/33`) | `3.57%` (`1/28`) | `0.00%` (`0/300`, `0.99%`) | `1.00 / 26.84 / 73.53` | `14.77` | `53.6 ms` | `47.46` | PASS (`50.3`) |
| **2** | `HearthProbe-Py v2` | 435f (+W3 blind) | `100%` W1–2 / `85.3%` W1–3 | `71` / `20` / `2` / — | `73.3%` (`33/45`) | `2.94%` (`1/34`) | `0.00%` (`0/300`, `0.99%`) | `1.12 / 32.08 / 85.24` | `11.76` | `63.4 ms` | `48.54` | PASS (`62.9`) |
| **2** | `hearth-probe-rs v1` (Rust) | 435f (+W3 blind) | `100%` W1–2 / `84.4%` W1–3 | `71` / `20` / `1` / — | `73.3%` (`33/45`) | `2.94%` (`1/34`) | `0.00%` (`0/300`, `0.99%`) | `0.23 / 1.90 / 5.18` | `150.33` *(176.1 int)* | `43.6 ms` | `30.57` | PASS (`7.2`) |
| **3** | `HearthProbe-Py v3` | 1,163f (`240.7 MiB`) | `100.00%` (`109/109`) | `71` / `20` / `18` / — | `100.0%` (`45/45`) | `0.00%` (`0/34`) | `0.00%` (`0/1,000`, `0.299%`) | `1.76 / 36.78 / 107.10` | `22.86` | `77.0 ms` | `58.25` | PASS (`121.9`) |
| **3** | `hearth-probe-rs v2` (Rust) | 1,163f (`240.7 MiB`) | `100.00%` (`109/109`) | `71` / `20` / `18` / — | `100.0%` (`45/45`) | `0.00%` (`0/34`) | `0.00%` (`0/1,000`, `0.299%`) | `0.21 / 1.69 / 5.83` | `368.06` *(418.9 int)* | `49.4 ms` | `40.63` | PASS (`4.17`) |
| **5** | `HearthProbe-Py v4` | **2,693f (`501.3 MiB`)** | **`100.00%` (`129/129`)** | **`71` / `20` / `18` / `20`** | **`100.0%` (`58/58`)** | **`0.00%` (`0/40`)** | **`0.00%` (`0/2,500`, `0.1198%`)** | `2.21 / 41.81 / 109.58` | `19.05` | `88.5 ms` | `73.84` | PASS (`197.0`) |
| **5** | **`hearth-probe-rs v3` (Rust)** | **2,693f (`501.3 MiB`)** | **`100.00%` (`129/129`)** | **`71` / `20` / `18` / `20`** | **`100.0%` (`58/58`)** | **`0.00%` (`0/40`)** | **`0.00%` (`0/2,500`, `0.1198%`)** | **`0.20 / 2.11 / 5.38`** | **`304.92`** *(**`345.3` int**)* | **`65.0 ms`** | **`46.67`** | **PASS (`3.83`)** |
| **5** | **`prod_hearth_scan_worker`** *(Landlock+seccomp)* | **2,693f (`501.3 MiB`)** | **`99.22%` (`128/129`)**\* | **`70`\* / `20` / `18` / `20`** | **`100.0%` (`58/58`)** | **`0.00%` (`0/40`)** | **`0.04%` (`1/2,500`, `0.1896%`)**† | **`0.26 / 4.04 / 16.62`** | **`157.56`** | **`67.4 ms`** | **`58.85`** | **PASS (`10.70`)** |

\* *Anonymous `SCM_RIGHTS` content-only fd scan (`probe.scan_bytes("", &buf)`); sole FN is Tier 1 `invoice_report.pdf` (benign ELF with `.pdf` extension), caught by parent `HearthAV/scanner.py` → **`129/129` (`100.00%`) combined production TPR**.*  
† *Sole OS FP is `/usr/share/vim/vim82/doc/pi_netrw.txt`, clean (`T0, 0.0`) in `hearth-probe` and triggered solely by legacy YARA-X string rules.*

### 2.2 Blind Zero-Shot Out-of-Distribution Generalization Curve

The strongest scientific proof against overfitting is measuring **pre-adaptation blind detection** on each freshly engineered Red-Team wave before Blue Team inspects any sample:

| Blind Wave Evaluation | Unseen Malicious Specimens | Pre-Adaptation Engine | Blind Zero-Shot TPR | Blind Lookalike FPR | Blind Fuzz Max |
| :--- | :-: | :--- | :-: | :-: | :-: |
| **Wave 2 (End of R1)** | `20` | `HearthProbe-Py v1` | **`0.00%` (`0 / 20`)** | `16.67%` (`1 / 6`) | `110.57 ms` |
| **Wave 3 (End of R2)** | `18` | `hearth-probe-rs v1` *(Py v2)* | **`5.56%` (`1 / 18`)** *(`11.11%` [`2/18`])* | `16.67%` (`1 / 6`) | `3.96 ms` *(`21.42 ms`)* |
| **Wave 4 (Start of R5)** | **`20`** | **`hearth-probe-rs v2` *(Py v3)*** | **`75.00%` (`15 / 20`)** *(**`75.00%` [`15/20`]***)* | **`0.00%` (`0 / 6`)** | **`2.36 ms`** *(`44.61 ms`)* |

Jumping from **`0.0% → 5.6% → 75.0%`** blind zero-shot TPR while simultaneously driving blind lookalike FPR from **`16.7% → 0.0%`** demonstrates that `HearthProbe`'s capability-graph, multi-stage deobfuscation, and structural binary slicing generalize across genuinely unseen offensive techniques.

---

## 3. Novel `HearthProbe` Architecture & Production Integration

`HearthProbe` ([HearthAV/core/crates/hearth-probe](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-probe/src/lib.rs), `14,125` SLOC across 8 modules, `#![forbid(unsafe_code)]`, `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]`) replaces brittle string/hash scanning with a **five-stage bounded zero-execution semantic pipeline** whose every stage is empirically justified by controlled leave-one-stage-out ablation (Round 3):

1. **Stage 0 — Multi-Offset SIMD Carving, Polyglots & Pure-Rust Containers ([stage0.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-probe/src/stage0.rs), [codecs.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-probe/src/codecs.rs)):** `memchr`-accelerated magic carving across arbitrary offsets for PNG/GIF89a/PDF/ELF/shell overlays, prefixed/ZIP64/diluted ZIPs, TAR, `ar`/`.deb`, SVR4 `cpio` (`070701`), PyInstaller MEI CArchives, and built-in zero-unsafe pure-Rust `deflate`/GZIP, BZip2, and LZMA1/LZMA2/XZ codecs under strict decompression-ratio and depth budgets (`-11.01 pp` TPR when ablated, $p = 4.88 \times 10^{-4}$).
2. **Stage 1 — Full-File Streaming Anchor Windowing & Recursive Deobfuscation ([stage1.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-probe/src/stage1.rs)):** Eliminates Round 0's 7-gap `>4 MiB` blind spots via Aho-Corasick full-file anchor windowing; performs depth-bounded recursive unwinding across Base64/32/85/Ascii85, hex, UTF-16LE/BE, ANSI-C/octal/unicode escapes, `rev`, ROT13/Caesar, shell `$IFS`/variable/`printf -v` concatenation, integer arrays, and single/multi-byte XOR (`+25` Tier-4 verdicts proven by ablation, $p = 2.98 \times 10^{-8}$).
3. **Stage 2 — Language-Agnostic 10-Class Abstract Capability Graph (ACG) ([stage2.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-probe/src/stage2.rs)):** Aho-Corasick-prefiltered capability conjunction engine modeling offensive behavior across Python, Bash/POSIX, JS/ESM, Ruby, Perl, PHP, Lua, PowerShell, gawk, Tcl, Nix, PostScript, Guile Scheme, GNU `m4`, CMake, Meson, systemd, SSH `ProxyCommand`, `.desktop`/GJS, and AI-agent `SKILL.md`/`AGENTS.md` files — paired with a universal Markdown/documentation prose-negation damper (`0 / 40` lookalike FPs, `0 / 2,500` real-OS FPs; `-56.88 pp` TPR when ablated, $p = 4.34 \times 10^{-19}$).
4. **Stage 3 — Zero-Symbol Native ELF, Multi-Arch Syscall Slicer & Bytecode Disassemblers ([stage3.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-probe/src/stage3.rs)):** Static multi-architecture backward/forward dataflow slicer for x86-64 (`0f 05`, including callee-saved registers, `[rsp+disp]`/`[rbp+disp]` stack-slot tracking, and inter-procedural `.rodata` trampoline tables), IA32 (`cd 80`), and AArch64 (`svc #0`); 4 KiB sliding-window entropy-dilution topology + RC4 S-box/wiped-section/PT_GNU_STACK morphology; $O(n)$ single/rolling/affine/2-byte XOR `.rodata`/`.data` IOC recovery; Go/Rust/Nim/Zig/Node-SEA capability extraction; and zero-execution `.pyc`, `.wasm`, JVM `.class`, `.luac`, and `EM_BPF` inspectors (`-31.19 pp` TPR when ablated, $p = 1.16 \times 10^{-10}$).
5. **Stage 4 & 4B — Calibrated Evidence Fusion & Zero-IOC Statistical Obfuscation Scorer ([lib.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-probe/src/lib.rs), [stage4_ml.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-probe/src/stage4_ml.rs)):** Fuses multi-stage corroboration into calibrated `T0–T4` verdicts and detects IOC-free bitshift/VM obfuscation loaders in Python and Node.js.
6. **Production Integration into `hearth-scan-worker` ([main.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bins/hearth-scan-worker/src/main.rs#L347-L404)):** `ProbeEngine::new()` is initialized alongside YARA-X *prior* to `hearth_ipc::confine(false)` (Landlock + seccomp lockdown), operating purely on in-memory byte slices read from `O_RDONLY` file descriptors transferred via `AF_UNIX SOCK_SEQPACKET + SCM_RIGHTS` with double `fstat` TOCTOU checks.

---

## 4. Runtime APT Intrusion Defense, Adversarial ML, Kernel/Firewall & Fire-and-Forget Autonomy

Beyond static file scanning, Rounds 4–5 hardened HearthAV's live runtime defense stack end-to-end:

| Production Subsystem | Hardened Production Code | Verified Quantitative Impact |
| :--- | :--- | :--- |
| **APT Provenance & Fusion (`hearth-fusion`)** | [graph.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-fusion/src/graph.rs), [rules.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-fusion/src/rules.rs), [lib.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-fusion/src/lib.rs), [scorer.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-fusion/src/scorer.rs), [apt_redteam.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-fusion/tests/apt_redteam.rs) | **64-entry risk-weighted LRU** + `180 s` tiered interpreter cred window + `1800 s` (`30 m`) long-horizon kill-chain fusion + `900 s` cross-lineage artifact credential taint + Space-Saving `prune_tail()` & frozen baseline anchor (`MAX_ANCHOR_DRIFT_NATS=3.0`). Live V2-ABI APT suite: **`0/5 → 5/5` (`100%`)**; Markov separation **`-0.719 → +21.075 nats`**; **`0` extra FPs** on 128,000-record `dev3_byte_replay` (`88.63 ms`); **`72/72`** tests PASS. |
| **Anti-Poisoning Local ML (`adaptive.py`)** | [adaptive.py](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/adaptive.py) | Hard threshold ceilings (`0.22 / 0.28 / 0.34`, strictly `< 0.45`), MAD quantile cap, anchor-bounded self-quarantine, Winsorized statistics, Huber-clipped SGD, and dual L2-ball weight projections (`0.15` window / `0.45` anchor) in a `WeakKeyDictionary` side-table preserving the 7-key HMAC schema. Saturation blinding **`1.0641 → 0.3400`** (`0% → 100%` TPR); boiling-frog **`512/750`** rejected, APT loss drop **`99.2% → 6.92%`**, L2 drift **`7.72 → 0.45`** (`0% → 100%` TPR); variance DoS **`2.15× → 1.00×`** (`0% → 100%`); stealth **`70% → 100%`**; **`0/500` benign FPR**. |
| **eBPF Sensor & Egress Firewall** | [sensor.bpf.c](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/sensor.bpf.c), [net_lsm.bpf.c](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/net_lsm.bpf.c) | Explicit `__USER32_CS == 0x23` IA32 compat dispatch (9 critical syscalls) + x86-64 `__NR_userfaultfd` & `__NR_bpf` (`BPF_PROG_LOAD`) (`45/45` IA32 capture); `(name && len && s->type == 1)` closes TCP Fast Open (`MSG_FASTOPEN`) outbound Strict/Lockdown bypass (`30/30` TFO blocked). |
| **Autonomous Containment & Service Continuity** | [response.py](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/response.py), [test_response.py](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/test_response.py), [hearthd.service](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/system/hearthd.service) | `drain()` defaults `keep_paused=True` on confirmed native malware (`0/150` active-ELF `SIGCONT` resumes, hash-chained `pause_retained` audit); `hearthd.service` hardened (`Before=network-pre.target systemd-user-sessions.service`, `OOMScoreAdjust=-900`, `StartLimitBurst=5`, `RestartSec=2` → `0` OOM/boot gaps, `50% → 88%` continuity). |
| **Fire-and-Forget `HearthGate` Architecture** | [hearthgate_sim.py](file:///home/self/Repo/Security/HearthAV%20Research%201/research/prototypes/hearthgate_sim.py), [round_04_hearthgate_sim.json](file:///home/self/Repo/Security/HearthAV%20Research%201/research/benchmarks/round_04_hearthgate_sim.json) | 5-tier `T0–T4` autonomy + immutable $\mathcal{E}_{\text{sys}}$ OS-safety exclusion (`0 / 1,800,000` lockouts, `8.9 µs` p99) + 2-strike circuit breaker (`98.0%` blast-radius cut) + dual-holder `hearth-anchor` (`100%` continuity, `0.0 ms` gap, `0` evicted alerts, `148.5 MiB` 64-UID RSS). Over `10,000` device-days (`5,345,320` events): **`0.9154 / 1,000`** 95% Poisson UCB (`< 1.0`), **`250/250` (`100%`)** pre-exec APT containment (`98.844% <= 5 ms`), `100%` vault restore. |

---

## 5. Complete Final Scorecard of All 18 Hypotheses (`H1–H18`)

| ID | Division | Hypothesis Summary | Final Status | Exact Empirical Evidence (Rounds 0–5) | Remaining QEMU / Field-Pilot Validation |
| :-: | :--- | :--- | :-: | :--- | :--- |
| **H1** | Static / Obf | Bounded Algebraic Deobfuscation, XOR Recovery & AST Normalization | **CONFIRMED** | `35/35` W1–W4 obfuscation (`100%`, incl. blind 4/4 W4 cascade/b32/UTF-16BE), `0/2,540` benign FPR (`0.1179%` UCB), `RS v3` p95 `2.11 ms`, `0/24` fuzz hangs, `+25 T4` ablation ($p=2.98\times 10^{-8}$) | None — production crate shipped |
| **H2** | Static / Cont | Streaming Overlap Scanning & Tolerant Polyglot/Container Carving | **CONFIRMED** | `20/20` W1–W4 containers/polyglots (incl. blind PNG+TAR+ZIP), **`304.9 MB/s` E2E / `345.3 MiB/s` int** (`>250 MiB/s`), `46.67 MiB` RSS (`<=64 MiB`), `0/2,540` FPR, ablation `-11.01 pp` ($p=4.88\times 10^{-4}$) | None — production crate shipped |
| **H3** | Static / Bin | Static Syscall Slicing & Stripped/Exotic Native Capability Recovery | **CONFIRMED** | `35/35` W1–W4 native ELF & eBPF (`100%`), `0/1,000` real OS ELF FPR (`0.2991%` UCB `<=1.0%`), OS ELF p95 `2.52 ms` (`<<25 ms`), ablation `-31.19 pp` ($p=1.16\times 10^{-10}$) | None — production crate shipped |
| **H4** | Static / BC | Safe Zero-Execution Bytecode Disassemblers & Exotic Script Parsers | **CONFIRMED** | `30/30` W1–W4 exotic scripts/bytecode/LOTL (incl. blind `.mjs`/`.pth`/CMake/Meson), `0/800` OS script FPR (`0.3738%` UCB), `0/24` fuzz crashes | None — production crate shipped |
| **H5** | Static / Core | `HearthProbe` Engine Superseding ClamAV | **CONFIRMED** | `129/129` (`100%`) standalone & `128/129` (`99.22%` content-only / `100%` combined) prod worker vs. ClamAV `0/91` ($p=8.08\times 10^{-28}$); **`75.0%` blind W4 zero-shot**; **`0.1198%` / `0.1896%` (`<0.20%`)** 95% UCB on 2,500 real OS files; `-95.2%` RSS, `-99.4%` cold start, `71.4×` throughput | Optional `>=50k` multi-distro corpus audit & retiring legacy YARA-X `pi_netrw.txt` match |
| **H6** | Binary / Sys | Stripped Static ELF Inline-Syscall Slicing (Multi-Arch + Stack + Trampolines) | **CONFIRMED** | `13/13` multi-arch x64/IA32/ARM64 + trampoline + callee-reg + `[rsp/rbp]` stack-spill ELFs (`100%`), `0/1,000` OS ELF FPR (`0.2991%` UCB), OS ELF p95 `2.52 ms` (`<5 ms`) | None — production crate shipped |
| **H7** | Binary / Pack | Multi-Window Entropy Topology & Packer/Overlay/Crypto Morphology | **CONFIRMED** | `7/7` wiped/diluted/RC4/2-byte-XOR/execstack packed ELFs (`100%`), `0/1,000` OS ELF + `0/2` compressed-`.rodata` FPs, OS ELF p95 `2.52 ms` (`<8 ms`) | None — production crate shipped |
| **H8** | Binary / BC | Unified Multi-Format Zero-Execution Bytecode Inspector | **CONFIRMED** | `7/7` (`8/8` w/ `.pyz` + W4 eBPF tracepoint `100%`), `0/2,540` FPR (`0.1179%` UCB), `<0.3 ms` max, `0/24` fuzz crashes | None — production crate shipped |
| **H9** | Kernel Sensor | ABI-Normalized Kernel Sensor (`ia32`), `userfaultfd`/`bpf` & Audit | **PARTIALLY CONFIRMED** | Production `sensor.bpf.c` IA32 `__USER32_CS==0x23` (9 syscalls) + x64 `userfaultfd`/`bpf` landed; `45/45` IA32 capture verified in sim | Run QEMU kernel-VM BPF verifier & `10k ev/s` ringbuf stress + add `pidfd_getfd`/dual-RX LSM hooks |
| **H10** | Kernel Net | TFO Strict Egress Fix, `INODE_STORAGE` Downloads Taint & Hardened `argv` | **PARTIALLY CONFIRMED** | Production `net_lsm.bpf.c` TFO outbound fix landed; `30/30` TFO blocked in sim; `20/20` host `hearth-netlink` PASS | Run 5 ignored QEMU-guest `hearth-netlink` tests; add `INODE_STORAGE` taint & hash-map grant/argv parsers |
| **H11** | Fusion / LRU | Risk-Weighted Bounded-Window Priority-Pinned LRU Eviction | **CONFIRMED** | Production `graph.rs` 64-entry risk-weighted LRU: `100%` survival vs 17k proc & 17k artifact flood; `72/72` PASS; `0` extra FPs on 128k replay (`88.63 ms`) | None — production crate shipped |
| **H12** | Fusion / Time | Tiered Credential Window (`30s/180s/600s`) & `30m` Multi-Tactic Fusion | **CONFIRMED** | Production `graph.rs`/`rules.rs`/`lib.rs`: 90s cred egress caught; 810s Persistence→Memfd→Egress escalated to `fusion.major` (`13.79`); `0` extra FPs on 128k replay + 250 edge cases | None — production crate shipped |
| **H13** | Fusion / Taint | Cross-Lineage Artifact Credential Taint + IA32/TFO Closure | **CONFIRMED** | Production `graph.rs`/`lib.rs` `CRED_ARTIFACT_TTL=900s` defeats PID laundering (`fusion.major`), paired with `45/45` IA32 & `30/30` TFO closure; `0` extra FPs | Optional explicit D-Bus/loopback/`SCM_RIGHTS` IPC graph edges |
| **H14** | ML / Poison | Anti-Poisoning Autoencoder (`adaptive.py` `<0.45`) + Frozen-Anchor Markov | **CONFIRMED** | Production `adaptive.py` (`0.22/0.28/0.34` caps, `512/750` rejected, L2 `7.72→0.45`, `100%` TPR across all 4 attacks, `0/500` FPR) & `scorer.rs` (`prune_tail` + frozen anchor, `-0.719 → +21.075 nats`) | None — production code shipped |
| **H15** | ML / Zero-Day | Local Zero-Cloud Behavioral Anomaly & WL-2 Graph-Motif Egress Asymmetry | **PARTIALLY CONFIRMED** | Zero-cloud `adaptive.py` `100/100` TPR & `0/500` FPR post-stealth-poison; `scorer.rs` `+21.075 nats` | Implement incremental 2-hop WL-2 CIFG motif hashing + `sk_verdict_storage.bytes_out` asymmetry in `hearth-fusion` |
| **H16** | Fire-and-Forget | `HearthGate` Sub-5ms Pre-Exec Gate + Production `hearth-scan-worker` | **PARTIALLY CONFIRMED** | **Production `hearth-probe` embedded in Landlock+seccomp `hearth-scan-worker`** (`4.04 ms` p95, `0.26 ms` p50, `99.22%` content-only / `100%` combined TPR, `0.1896%` 95% UCB); 10k-day sim `100%` (250/250) pre-exec containment (`98.844% <=5 ms`, `8.9 µs` $\mathcal{E}_{\text{sys}}$ p99) | Wire `gate.bpf.c` `exec_verdict_cache` + scoped `fanotify` in `hearthd` & validate on live QEMU/distro boot |
| **H17** | Fire-and-Forget | 5-Tier Autonomous Response, Zero-Lockout (`<1/1000` UCB) & `SIGSTOP` Fix | **CONFIRMED** | Production `response.py` `keep_paused=True` (`595/595` Py PASS); 10k-day sim: `0` $\mathcal{E}_{\text{sys}}$ lockouts, **`0.9154 < 1.0`** 95% Poisson UCB, `250/250` APT contained, `0/150` `SIGCONT` resumes, `98%` 2-strike breaker cut | Real-user Linux desktop field pilot (30–90 days) |
| **H18** | Fire-and-Forget | `hearthd.service` Hardening + Dual-Holder BPF Anchor & Acked Alert Rings | **PARTIALLY CONFIRMED** | Part A production `hearthd.service` landed (`0` OOM/boot gaps, `50% → 88%` continuity); Part B dual-holder `hearth-anchor` + lease-gated `uid=0` + acked rings verified at `100%` continuity (`0.0 ms` gap, `0` evicted alerts, `148.5 MiB` 64-UID RSS) in 100-cycle sim | Ship `hearth-anchor.service` (`BPF_LINK_UPDATE`), lease-gated `self.bpf.c`, & 256-slot `critical_rows` in `service.rs` |

---

## 6. Production Files Hardened in `HearthAV/` & Reproducible Commands

### 6.1 Exact Production Inventory (Verified in `git status`)

1. **New Zero-Unsafe Static/Binary Engine Crate (`14,125` SLOC, `#![forbid(unsafe_code)]`):**
   - [HearthAV/core/crates/hearth-probe/Cargo.toml](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-probe/Cargo.toml)
   - [HearthAV/core/crates/hearth-probe/src/lib.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-probe/src/lib.rs), [types.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-probe/src/types.rs), [codecs.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-probe/src/codecs.rs), [stage0.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-probe/src/stage0.rs), [stage1.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-probe/src/stage1.rs), [stage2.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-probe/src/stage2.rs), [stage3.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-probe/src/stage3.rs), [stage4_ml.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-probe/src/stage4_ml.rs)
2. **Confined Production Scan Worker (`Landlock + seccomp`, `AF_UNIX SOCK_SEQPACKET + SCM_RIGHTS`):**
   - [HearthAV/core/bins/hearth-scan-worker/Cargo.toml](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bins/hearth-scan-worker/Cargo.toml)
   - [HearthAV/core/bins/hearth-scan-worker/src/main.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bins/hearth-scan-worker/src/main.rs)
3. **APT Intrusion Detection & Provenance Fusion (`hearth-fusion`):**
   - [HearthAV/core/crates/hearth-fusion/src/graph.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-fusion/src/graph.rs)
   - [HearthAV/core/crates/hearth-fusion/src/lib.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-fusion/src/lib.rs)
   - [HearthAV/core/crates/hearth-fusion/src/rules.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-fusion/src/rules.rs)
   - [HearthAV/core/crates/hearth-fusion/src/scorer.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-fusion/src/scorer.rs)
   - [HearthAV/core/crates/hearth-fusion/tests/apt_redteam.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-fusion/tests/apt_redteam.rs)
4. **Kernel eBPF Sensor & Egress Firewall:**
   - [HearthAV/core/bpf/sensor.bpf.c](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/sensor.bpf.c)
   - [HearthAV/core/bpf/net_lsm.bpf.c](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/net_lsm.bpf.c)
5. **Adversarial ML, Autonomous Response & Systemd Hardening:**
   - [HearthAV/adaptive.py](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/adaptive.py)
   - [HearthAV/response.py](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/response.py) & [HearthAV/test_response.py](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/test_response.py)
   - [HearthAV/core/system/hearthd.service](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/system/hearthd.service)
   - [HearthAV/core/Cargo.lock](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/Cargo.lock)

### 6.2 Reproducible Verification & Benchmark Commands

```bash
# 1. Full Python regression suite (595/595 PASS)
python3 -m unittest discover -s "HearthAV" -p "test_*.py" -q

# 2. Full Rust workspace regression suite (160/160 PASS, 7 guest/env ignored) & strict clippy (0 warnings)
cargo test --offline --manifest-path "HearthAV/core/Cargo.toml" --workspace
cargo clippy --offline --manifest-path "HearthAV/core/Cargo.toml" --workspace --all-targets -- -D warnings

# 3. Round 5 Full 2,693-File / 2,500-Real-OS Scale Evaluation (Standalone RS v3, Production Worker, Py v4)
python3 research/benchmarks/eval_harness.py \
  --round 5 --corpus v5_scale \
  --engine hearthprobe_rs_v3 \
  --engine prod_hearth_scan_worker \
  --engine hearthprobe_py_v4 \
  --skip-metrics-append

# 4. Round 4 Live APT Fusion, Adversarial ML & 10,000-Device-Day HearthGate Verification
cargo test --offline --manifest-path "HearthAV/core/Cargo.toml" -p hearth-fusion --test apt_redteam -- --nocapture
python3 research/benchmarks/redteam_adaptive_ml.py
python3 research/prototypes/hearthgate_sim.py
```
