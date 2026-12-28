# HearthAV System-Wide Compute Baseline Audit (`exp1`)

> **Scope & Provenance:** Strictly read-only audit of live `HearthAV/` (`HearthAV/src/`, `HearthAV/core/`, `HearthAV/native/`, `HearthAV/confinement/`). All empirical numbers are cited verbatim from [exp1_results.json](reports/exp1_results.json), produced by [exp1_system_baseline_audit.py](experiments/exp1_system_baseline_audit.py). Zero files inside `HearthAV/` were modified. All synthetic fixtures are 100% benign (RFC 2606 `*.example` domains, RFC 5737 `TEST-NET` IPs, zero EICAR, zero malware execution) plus a small read-only `/usr/bin` ELF sample.
>
> **Host Environment:** Linux `7.2.15-76070215-generic` `x86_64`, Intel Core i5-11600K (6C/12T, L1d 288 KiB / 6 cores, L2 3 MiB / 6 cores, L3 12 MiB; `sse4_2`, `avx2`, `avx512f/dq/cd/bw/vl/ifma/vbmi/vbmi2/vnni/bitalg/vpopcntdq`, `aes`, `vaes`, `sha_ni`, `pclmulqdq`, `vpclmulqdq`, `gfni`), Python `3.10.12`, `gcc 11.4.0`, **no `rustc`** (Rust audited statically). `intel-rapl:0/energy_uj` is unreadable as non-root (`rapl_readable: false`), so energy figures below come strictly from an explicit analytical Horowitz (2014) / Le Sueur–Heiser (2011) model, never fabricated RAPL readings.

---

## 1. Executive Summary & Hypothesis Verdicts

| Hypothesis | Null Hypothesis (`H0`) | Acceptance Gate | Key Measured Evidence (`exp1_results.json`) | Verdict |
| :--- | :--- | :--- | :--- | :---: |
| **`H1`**: Cold-start Python import + eager regex compilation dominates single-shot CLI/sandbox-worker latency and RSS overhead. | Import + regex compile is `< 40%` of single-shot latency **or** `< 15 MiB` RSS overhead. | `>= 40%` single-shot latency **AND** `>= 15 MiB` `ΔVmRSS` overhead (checked on both `hearthprobe` and `hearthshell_sandbox_worker+preload`). | • `hearthprobe`: **98.48 ms** import (**79.8%** of `123.43 ms` single-shot `16 KiB` scan), **483** `re.compile()` calls, **`ΔVmRSS = 10.08 MiB`** (below 15 MiB gate).<br>• `hearthshell_sandbox_worker+preload`: **202.71 ms** import+preload (**91.6%** of `221.23 ms` single-shot pipeline check), **852** `re.compile()` calls, **`ΔVmRSS = 16.24 MiB`** (passes both gates). | **`REVISED`** |
| **`H2`**: Across all live HearthAV stages, `>= 70%` of total active compute/energy is concentrated in 5 quantifiable bottlenecks. | Top 5 named bottlenecks account for `< 70%` of modeled active compute/energy. | `>= 70%` share of total modeled `J/hr` (corroborated directly by `cProfile` & static overlap). | • Modeled hourly desktop scenario: **136.70 / 146.83 J/hr = 93.1%** in the 5 bottlenecks (`92.7%` active-only excluding `1 Hz` wakeups).<br>• Direct `cProfile` corroboration: `re.Pattern.search` (`29.5%`) + `re.Pattern.sub` (`10.6%`) + `re.Match.group` (`0.7%`) = **40.9%** of mixed `hearthprobe.scan_bytes` `tottime` (excluding Python wrapper frames). | **`ACCEPTED`** |

> **Why `H1` is honestly `REVISED` (not blindly `ACCEPTED`):**
> `H1` holds decisively on **latency** for both entrypoints (`79.8%` and `91.6%`, ~2× the `40%` threshold) and on **RSS** for `hearthshell_sandbox_worker+preload` (`16.24 MiB` `ΔVmRSS`, total `26.0 MiB` `VmRSS`), but `hearthprobe` alone adds `10.08 MiB` `ΔVmRSS` (total `19.9 MiB` `VmRSS`), missing the `15 MiB` delta gate. A precise revised statement is: *cold-start import + eager regex compilation accounts for **80–92%** of single-shot latency and **10–16 MiB** incremental `VmRSS` above bare CPython (`9.9 MiB`).*

---

## 2. Static Codebase Telemetry (`HearthAV/`)

### 2.1 LOC by Language & Domain

| Layer / Domain | Files | LOC | AST `re.compile()` |
| :--- | :---: | :---: | :---: |
| **Python Runtime (`HearthAV/src/`)** | **164** | **146,182** | **1,092** |
| └ `hearthshell` | 44 | 49,949 | 376 |
| └ `scanning` | 24 | 23,425 | 545 |
| └ `monitoring` | 25 | 19,492 | 62 |
| └ `desktop_ui` | 22 | 14,153 | 11 |
| └ `audit_policy` | 16 | 10,892 | 32 |
| └ `immune` | 8 | 9,947 | 11 |
| └ `setup` | 11 | 8,789 | 18 |
| └ `offline_rescue` | 9 | 7,724 | 33 |
| └ `unified_core` | 5 | 1,811 | 4 |
| **Python Tests (`HearthAV/tests/`)** | **195** | **71,196** | — |
| **Rust Workspace (`HearthAV/core/{crates,bins}`)** | **221** | **155,273** | — |
| └ 18 crates (`hearth-probe` 26,313; `hearth-fusion` 15,690; `hearth-rawfs` 14,869; `hearth-wall` 12,498; `hearth-tpm-attest` 11,781; `hearth-kernel-forensics` 10,317; `hearth-crossview` 9,053; `hearth-bpf` 7,649; `hearth-provenance` 6,798; `hearth-netlink` 6,725; others 9,911) | 183 | 131,604 | — |
| └ 6 binaries (`hearthd` 13,305; `hearthboot-guardian` 5,998; `hearth-scan-worker` 2,309; `hearth-ctl` 1,554; `hearth-recovery` 330; `hearth-feedd` 173) | 38 | 23,669 | — |
| **C11 Native Helpers (`HearthAV/native/`)** | 8 `.c` / 4 `.h` | 8,272 `.c` / 779 `.h` | — |
| **Legacy Confinement C (`HearthAV/confinement/`)** | 15 `.c` / 8 `.h` | 5,961 `.c` / 896 `.h` | — |
| **eBPF Core (`HearthAV/core/bpf/`)** | 10 `.bpf.c` / 10 `.h` | 4,790 / 870 | — |
| **eBPF Legacy Confinement (`HearthAV/confinement/`)** | 2 `.bpf.c` | 1,834 | — |

### 2.2 Regex, `subprocess`, and Timer/Poll Call Sites

- **Regex surface (`HearthAV/src/`):** **1,092** `re.compile()` sites across **74** modules + **510** inline `re.search`/`match`/`sub`/`findall`/... sites.
  - Top `re.compile()` modules: `hearthprobe_acg_rules.py` (**341**), `hearthshell_translate_rules.py` (**91**), `hearthshell_gate_rules.py` (**74**), `proc_inspect_rules.py` (**52**), `hearthprobe_deobf_codecs.py` (**43**), `hearthshell_powershell_rules.py` (**40**), `hearthshell_polyglot_rules.py` (**36**), `hearthshell_actionable.py` (**30**), `scanner.py` (**29**), `hearthshell_cert.py` (**28**), `inspection.py` (**27**), `hearthprobe_deep.py` (**23**), `hearthprobe_ml.py` (**21**).
  - Top inline `re.*` modules: `hearthshell_polyglot_rt.py` (**59**), `hearthshell_powershell.py` (**44**), `hearthshell_gate.py` (**40**), `hearthshell_deobf_emulators.py` (**39**), `hearthshell_translate_tools.py` (**32**), `hearthshell_probe_extract.py` (**25**), `guard.py` (**24**).
- **`subprocess` call sites (`HearthAV/src/`):** **86** sites across **29** modules. Top callers: `setup_desktop.py` (11), `recovery.py` (8), `setup_plan.py` (7), `guard.py` (5), `hearthshell_provenance.py` (5), `setup_core.py` (5), `desktop.py` (4), `steam.py` (4), `installer_tui.py` (3), `notify.py` (3), `offline_ui.py` (3), `setup_deb.py` (3).
- **Timer / sleep / poll / select sites:**
  - Python (`HearthAV/src/`): **123** call sites (top: `notify.py` 16 incl. 8 `time.sleep` + `select.poll` + `select.select` + `GLib.timeout_add_seconds`; `desktop.py` 15; `offline_ui.py` 9; `bash_inspector.py` 8; `setup_ui.py` 7; `setup_desktop.py` 6; `installer_tui.py` 5; `response.py` 5).
  - Rust (`HearthAV/core/{crates,bins}` static regex count): **201** text hits across source/test/example files; top production files: `hearthd/src/service.rs` (14), `hearthd/src/zones.rs` (11), `hearthd/src/analysis.rs` (10).

### 2.3 eBPF Hook Attachment Overlap Matrix

Expanding `net_cgroup_fallback.bpf.c`'s `#define HOOK(name, family, op) SEC("cgroup/" #name)` yields **116** `SEC(...)` declarations (exact match with `HearthAV/docs/generated/ABI_IPC_BPF_LEDGER.md`), covering **64** unique normalized hook names, of which **39** appear more than once:

- **18** `core_vs_legacy_confinement` overlaps (`core/bpf/{gate,sensor}.bpf.c` vs `confinement/{lsm/gate,sensor/sensor}.bpf.c`)
- **10** `core_multi_attach_AND_legacy_confinement` overlaps
- **9** `same_file_multi_version` overlaps (e.g., kernel ABI variants in `self.bpf.c` / `sensor.bpf.c`)
- **2** `core_multi_program_overlap` overlaps (`lsm/socket_connect`, `lsm/socket_sendmsg`)

**Crucial build-path finding:** In `HearthAV/packaging/build-core.py:455-514`, `unified_stage()` compiles `hearthd` (`core/bpf/*`) + `confinement/lsm/build-desk.sh --unified`; the non-unified `stage()` branch **still** invokes `confinement/sensor/build.sh` and `confinement/lsm/build.sh --core`.

**Active `core/bpf/`-only multi-program overlaps (12 hooks firing 2 BPF programs per syscall):**

| Hook (`SEC(...)`) | Program 1 | Program 2 |
| :--- | :--- | :--- |
| `lsm/file_open` | `gate.bpf.c:921` | `self.bpf.c:147` |
| `lsm/file_truncate` | `gate.bpf.c:1079` | `self.bpf.c:171` |
| `lsm/path_link` | `gate.bpf.c:1111` | `self.bpf.c:181` |
| `lsm/path_rename` | `gate.bpf.c:1100` | `self.bpf.c:159` |
| `lsm/path_rmdir` | `gate.bpf.c:1093` | `self.bpf.c:176` |
| `lsm/path_truncate` | `gate.bpf.c:1046` | `self.bpf.c:166` |
| `lsm/path_unlink` | `gate.bpf.c:1086` | `self.bpf.c:154` |
| `lsm/ptrace_access_check` | `gate.bpf.c:954` | `self.bpf.c:262` |
| `lsm/mmap_file` | `gate.bpf.c:938` | `wall_identity.bpf.c:20` |
| `lsm/file_mprotect` | `gate.bpf.c:946` | `wall_identity.bpf.c:32` |
| `lsm/socket_connect` | `net_lsm.bpf.c:322` | `wall_identity.bpf.c:204` |
| `lsm/socket_sendmsg` | `net_lsm.bpf.c:331` | `wall_identity.bpf.c:210` |

Additionally, `wall_identity.bpf.c:10-18` performs a hash-map `bpf_map_update_elem` + `bpf_map_lookup_elem` on `hw_taints` keyed by `struct process_key` instead of `BPF_MAP_TYPE_TASK_STORAGE` (O(1) task-local pointer without hash contention).

### 2.4 Python ↔ Rust Engine Duplication Inventory

| Subsystem Pair | Python Implementation | Rust Crate(s) | Coupling / Duplication Status |
| :--- | :---: | :---: | :--- |
| Static File Scanner | `hearthprobe*.py` — **19 files / 20,250 LOC** | `hearth-probe` — **27 files / 26,313 LOC** | `hearthprobe.py` runs pure Python independently; `monitor.py` separately spawns `hearth-scan-worker` (`2,309 LOC`) |
| Cross-Subsystem Fusion | `hearth_mesh*.py` — **3 files / 4,591 LOC** | `hearth-fusion` — **31 files / 15,690 LOC** | `hearth_mesh.py:7` explicitly mirrors `hearth-fusion::mesh` in pure Python |
| Package Provenance | `hearthprobe_deep.py` + `rescue_provenance.py` — **2 files / 2,357 LOC** | `hearth-provenance` — **7 files / 6,798 LOC** | Dual Python & Rust implementations |
| Offline Rescue Forensics | `rescue_*.py` + `crossview_snap.py` — **5 files / 5,317 LOC** | `hearth-kernel-forensics` (**10,317**), `hearth-rawfs` (**14,869**), `hearth-crossview` (**9,053**) | Python orchestration/fallbacks parallel Rust crates |
| Tamper-Evident Ledger | `ledger.py` — **1 file / 275 LOC** | `hearth-ledger` — **1 file / 377 LOC** | Dual hash-chain implementations |

**Total mirrored Python logic across these 5 domains:** **32,790 LOC** duplicating **~83,477 LOC** of Rust implementations.

### 2.5 `ctypes` FFI Boundary & Prebuilt Native Libraries

**14** modules in `HearthAV/src/` import `ctypes` (plus `HearthAV/packaging/portable.py` = 15 total repo-wide, matching `ABI_IPC_BPF_LEDGER.md`):

- **Dedicated HearthAV C11 `.so` FFI bridges (4 modules):**
  - `hi_bindings.py` (`immune`) → `libhi_core.so` (**48,248 B**; 21 `argtypes` / 21 `restype` bindings)
  - `hearthshell_atlas.py` (`hearthshell`) → `libhs_atlas.so` (**16,104 B**; 6 / 6 bindings; atlas data `hs_atlas.bin` **456,087 B**)
  - `hearthshell_lex.py` (`hearthshell`) → `libhs_lex_core.so` (**61,208 B**; 4 / 4 bindings)
  - `hearthshell_sandbox_worker.py` (`hearthshell`) → `libhs_confinement.so` (**20,624 B**; 3 / 3 bindings)
- **External / libc / preload bridges (10 modules):** `hearthprobe_containers.py` (`libzstd`, 5/5), `bash_inspector.py` (`libgtk-layer-shell.so.0` preload-only, 0/0), and `CDLL(None)` libc syscall helpers (`notify`, `behavior`, `deception`, `mem_inspector`, `vault`, `recovery`, `managed`, `script_guest`).
- **Prebuilt native executables:** `hearth-engine` (31,232 B), `hearth-shield` (44,728 B), `hs_sandbox_launcher` (26,536 B).

---

## 3. Live Empirical Measurements (`exp1_results.json`)

### 3.1 Cold-Start Import Latency & Memory (Clean `python3 -I -B`, 3 Runs)

*Methodological rigor note:* End-to-end process time, `wall_ms`, `VmRSS`, and `ΔVmRSS` come from clean **no-`tracemalloc`** subprocesses. `re.compile()` counts and `tracemalloc` peak heap come from a separate instrumented subprocess; `tracemalloc` inflates `re.compile` wall time (~2–3×) due to per-allocation tracing inside `sre_parse`/`sre_compile`, so `re_compile_ms` from the instrumented run is **not** divided by clean `wall_ms`.

| Entrypoint | Subprocess Wall (ms) | Import Wall (ms) | `VmRSS` After (MiB) | `ΔVmRSS` (MiB) | `tracemalloc` Peak (MiB) | `re.compile()` Count |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `__baseline__` (empty CPython) | 17.58 | 0.00 | 9.9 | 0.2 | 0.00 | 0 |
| `hearthshell_sandbox_worker+preload` | **232.70** | **202.71** | **26.0** | **16.2** | **11.15** | **852** |
| `monitor` | **195.80** | **169.92** | **27.9** | **18.2** | **12.82** | **534** |
| `proc_inspect` | **182.22** | **156.45** | **24.0** | **14.3** | **8.59** | **692** |
| `hearthprobe` | **121.17** | **98.48** | **19.9** | **10.1** | **5.41** | **483** |
| `hearthshell_translate` | 107.46 | 84.62 | 20.3 | 10.5 | 6.00 | 244 |
| `rescue_pipeline` | 82.21 | 57.71 | 21.8 | 11.9 | 7.59 | 30 |
| `hearth_immune` | 64.94 | 41.54 | 20.3 | 10.4 | 5.07 | 24 |
| `hearth_mesh` | 58.97 | 37.07 | 18.5 | 8.8 | 6.89 | 3 |
| `hearthshell_parser` | 48.53 | 27.58 | 16.9 | 7.1 | 3.01 | 10 |
| `hearthprobe_deep` | 48.01 | 27.63 | 17.5 | 7.7 | 4.95 | 25 |
| `hearthshell_gate` | 43.94 | 24.31 | 12.4 | 2.5 | 1.95 | 78 |
| `hearthshell_sandbox_worker` (no preload) | 42.10 | 21.27 | 17.7 | 7.9 | 3.73 | 5 |
| `hearth_immune_ml` | 39.70 | 18.82 | 16.6 | 6.9 | 2.93 | 3 |
| `guard` | 33.50 | 13.57 | 15.6 | 5.7 | 1.96 | 4 |
| `adaptive` | 26.79 | 8.09 | 14.6 | 4.8 | 1.12 | 0 |

**Key architectural finding:** `proc_inspect.py` (an on-request process inspector) eagerly imports `hearthprobe` and `hearthshell_python_ast` at module top level (`proc_inspect.py:30-31`), triggering **692** `re.compile()` calls and **156.45 ms** cold import latency even before inspecting a single PID.

### 3.2 Regex Import/Compile Breakdown (Within-Run Instrumented Share)

| Module | Total Import (ms)* | `re.compile` (ms)* | Within-Run Share | Patterns | µs / Pattern* |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `hearthprobe_acg_rules` | 130.50 | 116.07 | **88.9%** | 342 | 339.4 |
| `hearthshell_gate_rules` | 43.64 | 40.34 | **92.4%** | 74 | 545.1 |
| `hearthshell_powershell_rules` | 27.94 | 25.72 | **92.1%** | 40 | 643.0 |
| `hearthshell_polyglot_rules` | 29.13 | 22.78 | **78.2%** | 36 | 632.7 |
| `hearthshell_gate` | 67.36 | 48.08 | **71.4%** | 78 | 616.4 |
| `proc_inspect_rules` | 71.81 | 26.10 | 36.3% | 84 | 310.7 |
| `hearthprobe_deep_rules` | 56.15 | 18.19 | 32.4% | 53 | 343.3 |
| `hearthshell_translate_rules` | 110.48 | 29.58 | 26.8% | 109 | 271.4 |
| `mem_inspector_rules` | 46.97 | 0.66 | 1.4% | 3 | 219.0 |
| `hearth_mesh_rules` | 36.46 | 0.54 | 1.5% | 2 | 269.0 |

*\*Measured in `tracemalloc`-instrumented subprocess; within-run ratio reflects real dominance of eager NFA compilation over module bytecode loading.*

### 3.3 Live `hearthprobe.scan_bytes` / `scan_file` Throughput & `cProfile`

| Fixture | Bytes | Median (ms) | Throughput (MiB/s) | Verdict |
| :--- | :---: | :---: | :---: | :---: |
| `script_sh_1k` (`health_1k.sh`) | 1,024 | 1.01 | **0.97** | `clean` |
| `script_sh_16k` (`health_16k.sh`) | 16,384 | 7.36 | **2.12** | `clean` |
| `script_sh_64k` (`health_64k.sh`) | 65,536 | 27.97 | **2.23** | `clean` |
| `script_py_64k` (`formatter_64k.py`) | 65,536 | 13.78 | **4.53** | `clean` |
| `script_sh_256k` (`health_256k.sh`) | 262,144 | 76.91 | **3.25** | `clean` |
| `zip_archive_8x8k` (`bundle.zip`) | 4,397 | 4.60 | **0.91** | `clean` |
| `script_sh_1m` (`large_1m.sh`) | 1,048,576 | 64.09 | **15.60** | `clean` |
| `plain_text_1m` (`notes_1m.txt`) | 1,048,576 | 13.89 | **72.00** | `clean` |
| `binary_entropy_1m` (`blob_1m.bin`) | 1,048,576 | 12.25 | **81.64** | `clean` |
| `script_sh_4m` (`large_4m.sh`) | 4,194,304 | 90.54 | **44.18** | `clean` |
| `/usr/bin` ELF sample (10 binaries: `ls`..`wc`) | 730,576 | 30.61 total | **22.76** | 10/10 `clean` |

Notice the **38× throughput chasm**: benign shell scripts (`64 KiB`) scan at **2.23 MiB/s**, whereas high-entropy 1 MiB binary blobs skip Stage 1/2 text passes and scan at **81.64 MiB/s**. Also note a genuine security-UX sanity observation from our earlier fixture test: placing a `#!/usr/bin/env bash` shebang inside a `.txt` filename triggers `polyglot.ext_magic_masquerade` (`malicious`, score `6.5`) as expected.

**`cProfile` Top Hotspots (mixed 980,701-byte workload, total wall `116.51 ms`):**

| Share (`tottime`) | `tottime` (ms) | `cumtime` (ms) | Calls | Function |
| :---: | :---: | :---: | :---: | :--- |
| **29.5%** | 34.36 | 34.36 | 204 | `<method 'search' of 're.Pattern' objects>` |
| **10.6%** | 12.36 | 14.57 | 934 | `<method 'sub' of 're.Pattern' objects>` |
| **9.8%** | 11.46 | 14.46 | 13 | `hearthprobe_acg.py:426:_extract_cred_fetch_decode_exec_egress` |
| **6.0%** | 6.96 | 6.96 | 698 | `<method 'find' of 'bytes' objects>` |
| **5.5%** | 6.38 | 14.01 | 7 | `hearthprobe_deobfuscate.py:646:_unwind_shell_vars_and_ifs` |
| **4.0%** | 4.65 | 6.32 | 9 | `hearthprobe_acg_rules.py:1253:_fold_shell_vars` |
| **3.6%** | 4.21 | 7.30 | 13 | `hearthprobe_acg.py:691:_extract_persist_crypto_mem_net` |
| **3.3%** | 3.84 | 3.84 | 2 | `_collections._count_elements` (entropy byte histogram in Python!) |
| **3.0%** | 3.53 | 20.26 | 10 | `hearthprobe_deobf_codecs.py:919:_extract_codec_candidates` |
| **2.2%** | 2.57 | 4.20 | 10 | `hearthprobe_acg_rules.py:1175:_strip_hash_comment_lines` |

Direct `re.Pattern.{search,sub}` + `re.Match.group` calls account for **40.9%** of total wall time (`tottime`), and multi-pass Python string/regex extraction + deobfuscation dominates the remaining top 10.

### 3.4 HearthShell, `guard.py`, `hearth_immune_ml`, `adaptive`, and `proc_inspect`

- **HearthShell (`classify_clipboard_text`, `parse_bash`, `analyze_pillar_c`):**
  - Benign prose: `58 B` → **0.0593 ms** (`p95 = 0.0662 ms`); `264 B` → **0.1072 ms** (`p95 = 0.1436 ms`); `3,840 B` → **1.0570 ms** (`p95 = 1.8677 ms`) — all correctly `is_cli=False`.
  - Benign shell commands: `shell_simple` (`ls -la /tmp`) gate **0.0585 ms** / parse **0.0343 ms** / Pillar C total **0.4060 ms**; `shell_pipeline` gate **0.0838 ms** / parse **0.0969 ms** / Pillar C **0.9419 ms**; `shell_curl_jq` gate **0.0785 ms** / parse **0.0672 ms** / Pillar C **1.7145 ms**; `shell_multiline` gate **0.1322 ms** / parse **0.1547 ms** / Pillar C **1.0798 ms**.
  - Notice that cold worker startup (`202.71 ms`) is **215×** slower than inspecting one `shell_pipeline` (`0.94 ms`)!
- **`guard.sha()` read-only integrity hashing (`HearthAV/src/`):** **164** files / **6,224,885 B** in **11.98 ms** (**495.6 MiB/s**, `73.0 µs/file`, warm page cache via OpenSSL-backed `hashlib.sha256`).
- **`hearth_immune_ml.LiquidImmuneSentinel.observe()` (16 features):**
  - True quiescent (`[0.0]*16`, Delta-LIF skip active: `960 / 2001 = 47.98%` skipped overall across combined run): mean **19.71 µs** (`p50 = 17.77 µs`, `p95 = 31.05 µs`, `p99 = 47.15 µs`).
  - Active varying benign ticks: mean **54.72 µs** (`p50 = 53.80 µs`, `p95 = 59.91 µs`, `p99 = 74.46 µs`).
  - Model weights total **804 bytes** (`150` nnz weights) — fits inside 13 cache lines of L1d, yet Python dispatch takes **54.7 µs/tick** (~240k cycles at 4.4 GHz for ~150 weights!).
- **`adaptive.py` (12-feature pure-Python autoencoder):**
  - `Model.observe(..., train=True)`: mean **98.11 µs** (`p50 = 97.09 µs`, `p95 = 110.54 µs`, `p99 = 126.81 µs`).
  - `Baseline.score()`: mean **26.87 µs** (`p50 = 26.04 µs`, `p95 = 30.17 µs`, `p99 = 44.61 µs`).
- **`proc_inspect.ProcessInspector().snapshot_tree()`:** **45.78 ms** median across 5 runs (sandboxed `/proc` exposed `proc_count = 2` visible processes, yielding `22.9 ms/proc` dominated by fixed `/proc/net` + setup overhead inside the minimal container namespace).

---

## 4. Analytical Silicon Energy Attribution (Horowitz 2014 / Le Sueur–Heiser 2011)

*Constants:* `8.0 W` single Rocket Lake-S core active power (`8.0 mJ/ms`), `2.5 mJ` desktop `PC10 → C0` package wakeup penalty, `162.5 pJ/B` DRAM access (`1,300 pJ / 64-bit` Horowitz ISSCC 2014 baseline). Explicitly analytical (`intel-rapl` unreadable non-root).

### 4.1 Single-Operation Energy Cost

| Operation | Measured Latency | Analytical Energy (`mJ`) |
| :--- | :---: | :---: |
| Cold import `hearthshell_sandbox_worker+preload` | 202.71 ms | **1,621.6 mJ** |
| Cold import `monitor` | 169.92 ms | **1,359.4 mJ** |
| Cold import `hearthprobe` | 98.48 ms | **787.9 mJ** |
| `scan_bytes` `script_sh_1m` (1 MiB) | 64.09 ms | **512.7 mJ** |
| `adaptive.Model.observe` × 1,000 steps | 98.11 ms | **784.9 mJ** |
| `hearth_immune_ml.observe` × 1,000 active ticks | 54.72 ms | **437.8 mJ** |
| `proc_inspect.snapshot_tree` | 45.78 ms | **366.2 mJ** |
| `scan_bytes` `binary_entropy_1m` (1 MiB) | 12.25 ms | **98.0 mJ** |
| `guard.sha` src tree (5.94 MiB) | 11.98 ms | **95.8 mJ** |
| `scan_bytes` `script_sh_16k` (16 KiB) | 7.36 ms | **58.9 mJ** |
| `hearthshell` `shell_pipeline` (Pillar C) | 0.94 ms | **7.5 mJ** |
| Single `PC10 → C0` wakeup (analytical) | — | **2.5 mJ** |

### 4.2 Illustrative Active-Desktop Hourly Budget (`H2` Breakdown)

Scenario: 60 single-shot `16 KiB` scans, 20 `1 MiB` script scans, 12 HearthShell cold worker starts + 60 pipeline checks, 12 `guard` src-tree hashes, 60 `proc_inspect` sweeps, 36,000 active ML ticks, 10,000 adaptive steps, 3,600 `1 Hz` poll wakeups:

| Bottleneck Bucket | Modeled `J/hr` | Share of Total | Primary Multiplier Target |
| :--- | :---: | :---: | :--- |
| **B2.** Cold Python spawn & Py↔Rust duplication | **66.73 J/hr** | **45.4%** | Persistent daemon / Rust `hearth-probe` + `hearth-fusion` single source of truth |
| **B5.** Pure-Python ML & cryptographic loops | **23.61 J/hr** | **16.1%** | C11/SIMD INT8/FP32 micro-kernels (model is only 804 B!) + SHA-NI/BLAKE3 |
| **B4.** Repeated disk / procfs re-reads | **23.12 J/hr** | **15.7%** | `PAGEMAP_SCAN` / delta `/proc`, read-once `mmap`, epoch-keyed provenance oracle |
| **B1.** Multi-pass Python regex/byte scanning | **14.24 J/hr** | **9.7%** | Single-pass SIMD prefilter + Aho-Corasick / Hyperscan-style DFA + lazy compile |
| **B3.** Redundant poll/eBPF wakeups (`1 Hz`) | **9.00 J/hr** | **6.1%** | `0 Hz` event-driven push-wake, `BPF_RB_NO_WAKEUP`, LSM hook consolidation |
| *Other: bare CPython subprocess startup (`17.58 ms`)* | *10.13 J/hr* | *6.9%* | Eliminated along with B2 via persistent native workers |
| **Total (Top-5 Share)** | **146.83 J/hr** | **93.1% (`92.7%` active-only)** | **`H2` ACCEPTED (`>= 70%` gate)** |

---

## 5. Prioritized High-Leverage Targets for Downstream Sections

1. **Eliminate cold-start regex storms (P0):** Replace `hearthprobe_acg_rules.py` (341 patterns) + `hearthshell_*_rules.py` eager module-level compilation with lazy per-stage compilation or precompiled C11/Rust multi-pattern DFAs; lazy-import `hearthprobe` inside `proc_inspect.py`.
2. **Collapse Python↔Rust duplication (P0):** Make `hearth-probe` (`26,313 LOC`) and `hearth-fusion` (`15,690 LOC`) authoritative over `hearthprobe*.py` (`20,250 LOC`) and `hearth_mesh*.py` (`4,591 LOC`) via persistent IPC/FFI rather than cold-spawning Python.
3. **Consolidate overlapping eBPF hooks (P1):** Merge the **12** active `core/bpf/` multi-program LSM attachments (especially `gate` + `self` on 8 VFS hooks, `gate` + `wall_identity` on `mmap_file`/`file_mprotect`, `net_lsm` + `wall_identity` on `socket_connect`/`socket_sendmsg`), migrate `hw_taints` to `BPF_MAP_TYPE_TASK_STORAGE`, and retire non-unified `confinement/{lsm,sensor}` build paths when ready.
4. **Vectorize tiny ML kernels in C11/SIMD (P1):** `LiquidImmuneSentinel` (`804 B` weights) burns `54.7 µs/tick` in pure Python — >25× speedup is immediately reachable in C11 without leaving L1d cache.
5. **Single-pass scanning & `0 Hz` wakeups (P1):** Collapse `re.Pattern.{search,sub}` (`40.9%` of `scan_bytes`) and Python `_count_elements` entropy (`3.3%`) into single-pass C11/SIMD scanning, and eliminate redundant `time.sleep` / `1 Hz` polling sites.
