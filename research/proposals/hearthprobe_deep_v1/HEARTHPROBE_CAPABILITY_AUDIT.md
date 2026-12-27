# HearthProbe Capability Gap & Cross-Engine Asset Audit

**Program:** Pre-Session 12 Scientific Feasibility Study (`research/proposals/hearthprobe_deep_v1/`)  
**Data Source:** [`reports/exp1_results.json`](reports/exp1_results.json) (measured directly against live `HearthAV/` source tree; zero production files modified)  
**Date:** December 27, 2026

---

## 1. Live Codebase Inventory & Unintegrated Asset Ratio

HearthAV already contains nearly **`40,000` LOC of specialized analysis, provenance, live-process, memory, mesh, and microVM engines** sitting alongside HearthProbe (`0.939×` the entire size of HearthProbe itself) that are **not** yet composed into a unified on-request / mesh-escalated deep file probe:

| Component Group | Files | LOC | Current Relationship to HearthProbe |
| :--- | :---: | :---: | :--- |
| **`hearthprobe_py`** (`HearthAV/src/scanning/hearthprobe*.py`) | 16 | 16,494 | Core Python static engine (Stages 0–4B + `hearthprobe_explain.py`) |
| **`scanner_py`** (`scanner.py`, `inspection.py`, `scan_files.py`, `scan_preflight.py`) | 4 | 3,074 | Desktop scanner orchestration & bounded sampling |
| **`hearthprobe_rs`** (`HearthAV/core/crates/hearth-probe/src`) | 19 | 23,959 | Zero-unsafe Rust mirror (`100%` parity in Session 3 across 186 shared cases) |
| **`scan_worker_rs`** (`HearthAV/core/bins/hearth-scan-worker/src`) | 2 | 2,056 | Confined `SOCK_SEQPACKET` fd-only worker |
| **Total HearthProbe Core (`py + rs + worker`)** | **37** | **42,509** | — |
| **`hearthproc_py`** (`proc_inspect*.py`) | 3 | 2,361 | Calls `hearthprobe.scan_file` one-way; **HearthProbe cannot query live PID/FD/`dpkg` oracle back** |
| **`hearthmem_py`** (`mem_inspector*.py`) | 2 | 2,000 | **Not linked** for disk-vs-RAM unpacking comparison on suspect running files |
| **`hearthmesh_py`** (`hearth_mesh*.py`) | 2 | 2,749 | Emits `cue.probe_scan` only; **no separate VoI-gated `cue.deep_probe`** |
| **`hearthmesh_rs`** (`core/crates/hearth-fusion/src/mesh`) | 4 | 5,105 | `OP-eFuse` + `VoiGovernor`; **no `CueKind::DeepProbe` or Subjective Logic vacuity input** |
| **`hearthshell_specialists_py`** (`binary_explain`, `python_ast`, `powershell`, `pdg`, `dsl`, `detonate`, `nlg`, `actionable`) | 8 | 9,484 | **Not fused** into HearthProbe (e.g., `E05` Python LOTL missed by HearthProbe, caught `CRITICAL` by `hearthshell_python_ast`!) |
| **`hearth_provenance_rs`** (`core/crates/hearth-provenance/src`) | 7 | 6,798 | Offline `dpkg`/APT/FDO oracle; **not queried during desktop HearthProbe deep scans** |
| **`hearth_kernel_forensics_rs`** (`core/crates/hearth-kernel-forensics/src`) | 10 | 10,196 | Initramfs/LKM/eBPF forensics; **not callable for deep file inspection of `.ko`/initrd blobs** |
| **`hearth_immune_ml_py`** (`hearth_immune_ml.py`) | 1 | 1,214 | Sparse globally-monotone liquid sentinel design pattern (reusable for deep ML scoring) |
| **Total Cross-Engine Assets Ready to Compose** | **37** | **39,907** | **`0.939×` ratio — massive leverage without reinventing wheels** |

---

## 2. Hard Size & Window Caps Extracted from Live Code

These exact live constants create **structural blind spots on large files** (`E01`, `E02`, `E09` in Exp 1; `0/3` detected past 32 MiB in Exp 2):

| Source Module | Constant | Value | Operational Consequence |
| :--- | :--- | :---: | :--- |
| `hearthprobe.py` | `MAX_READ_BYTES` | **32 MiB** (`33,554,432 B`) | Anything past 32 MiB is silently unread (`file:read_capped:33554432`), collapsing score to `0.0 / T0` |
| `hearthprobe.py` | `MAX_STAGE1_BUDGET_BYTES` | **2 MiB** (`2,097,152 B`) | Extracted archive views past 2 MiB lose Stage 1 deobfuscation |
| `hearthprobe.py` | `MAX_EXTRACTED_VIEWS_ANALYZED` | **512** | Large multi-member archives drop remaining entries |
| `hearthprobe.py` | `MAX_STAGE3_VIEWS` | **16** | Archives with >16 embedded ELFs/bytecodes skip later binaries |
| `hearthprobe.py` | `MAX_RECOVERED_VIEWS_PER_BIN` | **8** (`256 KiB` ea) | Limits Stage 3 → Stage 1/2 feedback depth |
| `hearthprobe_ml.py` | `MAX_STAT_SCAN_BYTES` | **128 KiB** (`131,072 B`) | Reads 64 KiB head + 64 KiB tail only — **entire interior of large scripts is invisible to Stage 4B ML** |
| `scanner.py` | `SAMPLE` | **512 KiB** (`524,288 B`) | Real-time fast sample width |
| `scanner.py` | `TEXT_BUDGET` / `ARCHIVE_BUDGET` | **4 MiB** (`4,194,304 B`) | Fast-path windowed sampling caps |
| `scanner.py` | `BINARY_BUDGET` | **8 MiB** (`8,388,608 B`) | Fast-path binary sampling cap |
| `hearth-scan-worker/src/main.rs` | `MAX` | **16 MiB** | In-memory full-buffer threshold |
| `hearth-scan-worker/src/main.rs` | `STREAM_SCAN_MAX` | **64 MiB** | Rust worker hard ceiling (misses 66 MiB payload in `E02` and 128/512 MiB files) |
| `hearth-scan-worker/src/main.rs` | `MAX_ELF_EXEC_SCAN_BYTES` | **16 MiB** | Limits `.text` scanning on massive binaries (Electron/Go/games/AI runtimes) |

---

## 3. 16-Dimension Deep File Inspection Capability Matrix

Current standalone HearthProbe scores **`3.0 / 16.0` (`18.75%`)**:

| ID | Dimension | Score | Current Gap Summary |
| :--- | :--- | :---: | :--- |
| `D01` | Multi-stage polyglot & container carving | **1.0** | Strong Stage 0 carving, ZIP/TAR/AR/CPIO/GZ/BZ2/XZ/ZSTD, PNG/JPEG/GIF/PDF polyglots |
| `D02` | Deobfuscation & XOR cryptanalysis | **0.5** | Multi-codec + cribbed XOR present; **no blind spectral repeating-key XOR recovery** |
| `D03` | Size-invariant streaming (`> 64 MiB`) | **0.0** | Hard caps at 32 MiB (Py) / 64 MiB (Rust) / 128 KiB (Stage 4B) |
| `D04` | Exact change-point localization (PELT/CUSUM) | **0.0** | Fixed 4 KiB entropy scan capped at 128 KiB; no full-file segmentation |
| `D05` | Higher-order info theory (Rényi, MI, NCD) | **0.0** | 0th-order Shannon $H_1$ + $\chi^2$ only |
| `D06` | Low-entropy packing defense (Mantovani 2020) | **0.0** | `h_thresh = 7.65` misses byte-stuffed (`H1 = 4.98`) and nibble-packed blobs |
| `D07` | Statistical file-nature fallback (Chameleon) | **0.0** | Magic + extension driven; no JS-divergence / Markov content fallback |
| `D08` | AI/ML artifact inspection | **0.0** | No Pickle opcode VM audit, Safetensors offset validation, or GGUF Jinja2 SSTI scanner |
| `D09` | Deep language specialists fusion | **0.5** | ACG + ELF/bytecode present; does not invoke HearthShell Python AST, PS, PDG, Go/Rust SBOM |
| `D10` | Provenance calibration (`dpkg`/APT/FDO) | **0.0** | Produces uncontextualized T3/T4 hits (**4/60 = 6.67%** in Exp 1) |
| `D11` | Live process & memory linkage (`HearthProc`/`Mem`) | **0.0** | Cannot check if a file is running, unlinked, `memfd`-backed, or unpacked in RAM |
| `D12` | Epistemic uncertainty calculus (`b, d, u`) | **0.0** | Single scalar `[0..10]` score; conflates "clean" with "unread/opaque" |
| `D13` | Monotone risk guarantee | **0.5** | Deduped max-base helps, but truncation silently collapses risk to `0.0 / T0` |
| `D14` | Mesh VoI deep-escalation cue | **0.0** | `HearthMesh` only has `CueKind::ProbeScan`; no distinct `CueKind::DeepProbe` tier |
| `D15` | Plain-English multi-axis scores & 6-Q report | **0.5** | `hearthprobe_explain.py` maps signals well, but lacks nature, origin, coverage %, `(b, d, u)`, live PID |
| `D16` | Opt-in MicroVM detonation hook | **0.0** | `hearthshell_detonate.py` exists separately; unlinked from uncertain-binary escalation |

---

## 4. Real Host Baseline & Known Edge-Case Findings (`n = 60`)

From `exp1_results.json` (`host_baseline_60`):
- **Latency:** mean `9.323 ms`, p50 `2.351 ms`, p95 `24.051 ms`, max `220.004 ms` across `13,667,946` bytes (`13.03 MiB`).
- **Uncontextualized T3/T4 findings (`4/60 = 6.67%`):**
  1. `/usr/bin/pop-system-updater` (`7.34 MiB`, `T4`, `9.0`, `elf.raw_syscall_injection`) — **`dpkg`-verified** `pop-system-updater` (Exp 4)!
  2. `/usr/bin/gnome-shell-perf-tool` (`10.6 KiB`, `T3`, `8.0`, `ACG_STAGED_REMOTE_EXEC`) — **`dpkg`-verified** `gnome-shell` (Exp 4)!
  3. `/usr/bin/ssh-add` (`170.4 KiB`, `T3`, `8.0`, `elf.xor_rodata_iocs`) — **`dpkg`-verified** `openssh-client` (Exp 4)!
  4. `/usr/bin/grass78` (`89.1 KiB`, `T3`, `7.5`, `ACG_PERSIST_CLASSIC`) — legitimate installed GIS launcher.
- **File-nature / provenance fields emitted by current `hearthprobe.scan_file()`:** **`0 / 60` (`0.0%`)**.
- **Unmodified HearthProbe recall on `E01`–`E09` deep-evasion suite:** **`2 / 9` (`22.22%`)** — missed `E01` (40 MiB bloated), `E02` (70 MiB overlay), `E03` (low-entropy stuffed `H1=4.9764`), `E04` (19B repeating XOR), `E05` (Python LOTL — **caught by `hearthshell_python_ast`!**), `E06` (Pickle RCE opcodes), `E07` (GGUF Jinja2 SSTI). Caught `E08` (Chameleon shell dropper, `T3/7.5`) and `E09` (6 MiB script text path, `T4/8.5`, though **Stage 4B ML returned `0.0`**!).
- **Diagnostic `E10` (Compressed vs Encrypted):** Current 4 KiB `(H1, chi2)` rule flagged **3 blocks** of headerless benign raw DEFLATE (`H1=7.9509, chi2=5094.22`) alongside **16 blocks** of CSPRNG (`H1=7.9971, chi2=262.98`) — **`confused: true`**.
