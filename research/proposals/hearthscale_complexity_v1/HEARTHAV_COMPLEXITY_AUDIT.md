# HearthAV Empirical Complexity Audit Dossier

- **Program:** Pre-Session 16 Research Proposal (`research/proposals/hearthscale_complexity_v1/`)
- **Date:** December 27, 2026
- **Evidence Sources:** [`reports/exp1_results.json`](reports/exp1_results.json) · [`reports/exp2_results.json`](reports/exp2_results.json) · [`reports/exp3_results.json`](reports/exp3_results.json) · [`reports/exp4_results.json`](reports/exp4_results.json)
- **Scope:** Strictly read-only empirical measurements over live `HearthAV/` source, `HearthAV/docs/generated/codebase_graph.json`, `HearthAV/docs/subsystems.json`, and full `git` history. Zero production files modified.

---

## 1. Executive Telemetry Snapshot

| Dimension | Measured Value | Source |
| :--- | :---: | :--- |
| Total Runtime Code (`Py + Rust + C/BPF` classified tiers) | **325,789 LOC** | `exp4_results.json` |
| Python Runtime Modules (non-test root) | **173** modules (**149,161 LOC**, **4,335** functions) | `exp2_results.json` |
| Rust Workspace (`HearthAV/core`) | **24** crates/bins (**221** `.rs` files, **155,273 LOC**, **3,568** fns) | `exp1/exp2` |
| C11 & eBPF Native Surface | **66** `.c`/`.h` files (**23,228 LOC**; **30** BPF files / **8,892 LOC**) | `exp2_results.json` |
| Root Monolithic Installer (`install-hearthav.sh`) | **4,292 LOC** (+ **21** `.sh` files / **1,358 LOC** inside `HearthAV/`) | `exp2_results.json` |
| Research Corpus vs. Production Ratio | **2,110,151 LOC** (`research/`) / **325,789 LOC** = **6.48×** | `exp4_results.json` |
| Git History Velocity | **1,490** total commits (**1,260** non-merge; **830** HearthAV) in **12 active days** | `exp3_results.json` |
| Active/Tracked Git Branches | **58** total (**29** `subagent-*`, **20** `research/*`) | `exp3_results.json` |
| Kernel & Confinement Attack Surface | **27** systemd units (**12** privileged caps, **6** legacy), **116** eBPF hooks, **80** maps | `exp4_results.json` |
| Wire / ABI / FFI Contracts | **38** C `_Static_assert`s, **8** Rust IPC sockets, **15** Python `ctypes` modules | `exp4_results.json` |
| Policy & Deployment Combinatorics | **16** prefs (**2,359,296**) × **1,620** env states = **3,822,059,520** (**10^9.58**) | `exp4_results.json` |

> **Key Note on Historical Velocity:** On `2026-12-20` alone the repository absorbed **729** non-merge commits (including directory reorganization), followed by **124** (`2026-12-25`), **52** (`2026-12-26`), and **130** (`2026-12-27`). That AI-accelerated pace puts HearthAV squarely inside the regime identified by He et al. (CMU/MSR 2025, `arXiv:2511.04427`): *short-term velocity surges compound architectural complexity unless automated governance scales alongside code generation.*

---

## 2. Essential vs. Accidental Complexity Classification (Brooks 1987)

| Subsystem | Privilege Tier | Essential Complexity (Domain-Irreducible) | Accidental Complexity (Eliminable / Reducible) |
| :--- | :--- | :--- | :--- |
| `unified_core_bpf` | `privileged-kernel` | eBPF LSM/XDP/cgroup hooks, verifier constraints, atomic policy swap, netlink firewalling | **149,897 LOC** (`46.01%`) in privileged tier incl. parsers; dual Py↔Rust `HearthMesh` mirror; `service.rs` at **2,468 LOC** |
| `legacy_kernel_confinement` | `privileged-kernel` | Fallback confinement on older kernels lacking unified BPF LSM | **6** duplicate legacy systemd units; `gate.bpf.c` (**0.512** sim) & `sensor.bpf.c` (**0.502** sim) diverged from `core/bpf/` |
| `offline_boot_rescue` | `privileged-kernel` | RawFS (`ext4`/`btrfs`/`xfs`/`LUKS`), TPM 2.0 attestation, cross-view forensics | Build script `build-offline.py` misplaced inside runtime subsystem; offline/rescue manual-only shipping roots |
| `scanning_engines` | `unprivileged-user` | Streaming PELT/entropy, container carving, ML artifact VMs, ELF/bytecode emulation | Dual Py (**20,250 LOC**) ↔ Rust (**25,899 LOC**) `HearthProbe` engines; `1,318`-LOC Rust fn `extract_view_capabilities` |
| `bash_inspector` | `service-sandboxed` | POSIX/Bash/PS/Python AST deobfuscation, Phase-2 Landlock+seccomp worker | **16** untested modules (**18,630 LOC**); `hearthshell_words.py:_decompose_word` (`CogC=302`); **37** manual worker preloads |
| `monitoring_response` | `unprivileged-user` | Real-time intake, deception decoys, hash-bound vault, live `HearthMem` & `HearthProc` | `mountpolicy` misplaced here (imported upward by `scanner` & `audit`); `hearth_mesh.py` churn/parity coupling |
| `hearth_immune` | `unprivileged-user` | Closed-loop persistence healing, liquid ML sentinel, C11 `O_NOFOLLOW` primitives | `hi_core.c` (**2,507 LOC**); grandfathered functions (`verify` **443**, `handle_signal` **347**, `heal` **304** LOC) |
| `audit_policy_integrity` | `service-sandboxed` | Hash-chained ledger, independent `guard.py`, FIDO2 authority gates, typed preferences | **Straddles 2 strata:** mixes pure S0 leaves with S2 orchestrators; `guard.py` mixes runtime checks + shipping manifest (`86` `.py` refs) |
| `desktop_ux` | `unprivileged-user` | GTK 3 dashboard, LunaTUI renderer, audio cues, SteamOS & guided setup UX | Shared primitives (`notify`, `voices`, `alloy`, `desktop_choices`, `desktop_themes`) stuck in S3; `setup_desktop.py` at **1,997 LOC** |
| `build_release_qa` | `build-release` | Reproducible packaging, signing, hermetic VM harnesses | **11** scattered module-inventory files; `install-hearthav.sh` monolith (**4,292 LOC**); `gen_docs.py` (**1,679 LOC**, `CogC=888`) |

---

## 3. Structural Graph, DSM & Subsystem SCC Audit (`exp1_results.json`)

### 3.1 Python Root DSM vs. Rust Workspace DSM

| Metric | Python Root (`N=173`) | Rust Workspace (`N=24`) | Ratio / Insight |
| :--- | :---: | :---: | :--- |
| Direct Dependency Edges | **529** | **42** | Avg fan-out **3.06** (Py) vs **1.75** (Rust) |
| Graph Density | **0.0178** | **0.0761** | Sparse module graph in Python |
| Propagation Cost (`PC`, MacCormack 2006) | **12.24%** | **11.98%** | Nearly identical `PC`! |
| Decoupling Level (`DL`, Mo et al. ICSE 2016) | **0.1359** | **0.5035** | Rust is **3.70× more decoupled** despite equal `PC`! |
| Largest Residual Group Share | **158 / 173 (91.33%)** | **14 / 24 (58.33%)** | Python lacks hard design-rule isolation walls |
| `DRSpace` Hub Count | **9** hubs | **2** hubs (`hearth-ipc`, `hearth-policy`) | Clean contract core in Rust |

**Hidden Blast-Radius Bombs (`direct fan-in <= 5`, transitive blast radius `>= 25%` of runtime):**
Spearman correlation between direct fan-in and transitive blast radius is only **`rho = 0.6761`**, leaving **19 hidden blast-radius bombs** invisible to naive direct-caller counts:

| Module | Direct Fan-In | Transitive Dependents | Runtime Share | Amplification Ratio |
| :--- | :---: | :---: | :---: | :---: |
| `hearthprobe_binary_bytecode` | **1** | **52** | **30.06%** | **52.0×** |
| `hearthprobe_binary_elf` | **1** | **52** | **30.06%** | **52.0×** |
| `hearthprobe_acg_rules` | **1** | **46** | **26.59%** | **46.0×** |
| `hearthprobe_deobf_codecs` | **1** | **46** | **26.59%** | **46.0×** |
| `hearthprobe_polyglot` | **1** | **46** | **26.59%** | **46.0×** |
| `hearthprobe_acg` | **1** | **45** | **26.01%** | **45.0×** |
| `hearthprobe_archive_formats` | **2** | **47** | **27.17%** | **23.5×** |
| `hearthprobe_container_common` | **5** | **58** | **33.53%** | **11.6×** |

*(Top overall transitive blast radius: `guard.py` at **61 / 173 = 35.26%**, direct fan-in `29`. Top Rust transitive blast radius: `hearth-policy` at **9 / 24 = 37.5%**, `hearth-ipc` & `hearth-netlink` at **5 / 24 = 20.83%**.)*

### 3.2 Subsystem-Level Cyclic Collapse & Untested Module Gap

- **Subsystem Python Graph (`10` subsystems):** `349` intra-subsystem edges vs **`180` cross-subsystem edges (`34.03%`)**.
- **Subsystem Propagation Cost:** **`91.00%`**.
- **Strongly Connected Components (`SCC`):** Only **`2` SCCs** — **9 of 10 subsystems** collapse into one giant mutual-reachability knot (only `legacy_kernel_confinement` stands outside).
- **Bidirectional Subsystem Pairs:** **`12`** cyclic pairs:
  `audit_policy_integrity ↔ bash_inspector (1/5)`, `audit_policy_integrity ↔ desktop_ux (3/31)`, `audit_policy_integrity ↔ hearth_immune (1/5)`, `audit_policy_integrity ↔ monitoring_response (5/32)`, `audit_policy_integrity ↔ scanning_engines (9/3)`, `audit_policy_integrity ↔ unified_core_bpf (2/2)`, `bash_inspector ↔ desktop_ux (3/6)`, `bash_inspector ↔ monitoring_response (1/5)`, `build_release_qa ↔ desktop_ux (4/1)`, `build_release_qa ↔ offline_boot_rescue (1/1)`, `desktop_ux ↔ monitoring_response (6/2)`, `monitoring_response ↔ scanning_engines (19/1)`.
- **Newman Modularity:** Declared **`Q = 0.4623`** vs. greedy community baseline **`Q = 0.5462`** (`k = 16`, gap = **`0.0839`**).
- **Counterfactual Surgery Findings:**
  - *Naive 10-subsystem 4-stratum DAG:* requires cutting **`36` edges (`6.81%`)** — and even unconstrained greedy feedback-arc min-cut requires **`33` edges (`18` pairs)** — proving the knot is *structural*, not a single stray import. Root cause: `21` of `29` upward edges originate inside `audit_policy_integrity`.
  - *Repartitioned 12-unit 4-stratum DAG (`H5b`):* splitting `audit_policy_integrity` into Stratum-0 `integrity_substrate` + Stratum-2 `audit_policy_orch`, extracting Stratum-0 `ui_primitives`, and moving `build-offline` to `build_release_qa` (`23` reassigned modules) drops Subsystem `PC` from **`91.00% → 72.22%`** *with zero code changes*, and achieves a **100% acyclic 12-SCC DAG (`max SCC = 1`, `PC = 37.50%`)** by breaking just **`15` edges (`2.84%`)** (`5` upward + `10` same-stratum).
- **Untested Runtime Modules (`0` indexed test references):** **`31 / 173` (`17.92%`, `28,878 LOC`)**:
  - `bash_inspector`: `16` modules (`18,630 LOC`)
  - `scanning_engines`: `5` modules (`4,986 LOC`)
  - `desktop_ux`: `6` modules (`3,434 LOC`)
  - `monitoring_response`: `2` modules (`1,090 LOC`)
  - `build_release_qa`: `2` modules (`738 LOC`)

---

## 4. Cognitive Complexity, Goodhart Pathology & Polyglot Blind Spots (`exp2_results.json`)

### 4.1 Goodhart's Law on Python LOC-Only Caps (`<= 2,000` module / `< 300` function)

- **Module Ceiling-Hugging:** `0` modules exceed `2,000` LOC (ratchet passes!), yet **`12 / 173` (`6.94%`)** sit at **`>= 1,800 LOC`** and **`8`** sit at **`>= 1,900 LOC`** (`setup_desktop.py` `1,997`, `monitor.py` `1,990`, `guard.py` `1,980`, `hearth_immune.py` `1,966`, `hearthshell_translate_commands.py` `1,962`, `hearth_immune_persist.py` `1,929`, `scanner.py` `1,920`, `hearthprobe_binary_cpu.py` `1,902`).
- **Function Ceiling-Hugging:** `12` functions cluster at **`250–299 LOC`** (just under the `300`-LOC cap); `6` grandfathered legacy functions sit at `>= 300` LOC.
- **Extreme Complexity Passing LOC Gates Unflagged:** Across **`4,335`** Python functions:
  - `CC > 15`: **`943` (`21.75%`)** · `CC > 25`: **`481` (`11.10%`)**
  - `CogC > 15` (Sonar threshold): **`1,108` (`25.56%`)** · `CogC > 25`: **`709` (`16.36%`)** · `CogC > 50`: **`281` (`6.48%`)** · `CogC > 100`: **`87` (`2.01%`)**
  - `max_nesting >= 6`: **`60`** functions
  - **LOC-Gate False Negative Rate:** **`276 / 281` (`98.22%`)** of `CogC > 50` functions, **`703 / 709` (`99.15%`)** of `CogC > 25` functions, and **`475 / 481` (`98.75%`)** of `CC > 25` functions **pass the `< 300 LOC` gate cleanly** (even though rank correlation `Spearman(LOC, CogC) = 0.8760` — the threshold `300 LOC` is simply too coarse!).

**Top 10 Python Functions by Exact Campbell (2018) Cognitive Complexity:**

| Function | LOC | CC | `CogC` | Max Nest | Passes `< 300 LOC`? |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `hearthshell_pdg.py:rewrite_idioms` (L900) | 328 | 142 | **311** | 8 | Legacy cap |
| `hearthshell_words.py:_decompose_word` (L850) | 249 | 114 | **302** | 6 | **Yes (missed!)** |
| `hearthshell_deobf_emulators.py:_eval_call` (L1448) | 183 | 148 | **248** | 5 | **Yes (missed!)** |
| `hearthshell_translate_commands.py:_lower_pipelines` (L142) | 256 | 110 | **248** | 6 | **Yes (missed!)** |
| `hearthprobe_acg.py:_extract_persist_crypto_mem_net` (L691) | 226 | 200 | **222** | 5 | **Yes (missed!)** |
| `hearthshell_parser.py:_read_next_token` (L170) | 200 | 87 | **216** | 6 | **Yes (missed!)** |
| `hearthshell_words.py:_scan_balanced_paren` (L187) | 210 | 95 | **212** | 6 | **Yes (missed!)** |
| `hearthshell_probe_extract.py:_walk_ast_heredocs_and_vars` (L768) | 202 | 71 | **211** | 7 | **Yes (missed!)** |
| `hearthprobe_acg.py:_extract_cred_fetch_decode_exec_egress` (L426) | 206 | 171 | **207** | 4 | **Yes (missed!)** |
| `hearthshell_deobf_emulators.py:_emulate_sed` (L736) | 201 | 77 | **206** | 9 | **Yes (missed!)** |

### 4.2 Ungoverned Polyglot Blind Spots (Rust, C11, Bash, Governance Tooling)

- **Rust (`221` files, `155,273 LOC`, `3,568` fns):** `0` files over `2,500 LOC`, but **`5` (`2.26%`)** sit at `>= 2,250 LOC` (`service.rs` `2,468`, `apt_anchor.rs` `2,442`, `codecs.rs` `2,431`, `live.rs` `2,320`, `initramfs.rs` `2,267`). **Zero function-length gate exists in Rust:** **`83` functions are `>= 200 LOC`** and **`47` are `>= 300 LOC`**, topped by `hearth-probe/src/stage2/extract.rs:extract_view_capabilities` (**`1,318 LOC`**), `hearth-probe/src/lib.rs:content_only_empty_hint_detects_supply_chain_and_agent_threats` (**`1,267 LOC`**), `hearth-probe/src/stage3/elf.rs:analyze_elf` (**`1,266 LOC`**), and `hearth-crossview/src/persistence/mod.rs:rules` (**`1,165 LOC`**). There are **`217` `unsafe` token occurrences** across **`60` files** (`44` files declare `forbid(unsafe_code)`) and **`853` `.unwrap(` occurrences**.
- **C11 & eBPF (`66` files, `23,228 LOC`):** No size gate exists; **`2` files exceed `2,500 LOC`**: `native/hearthshell/hs_lex_core.c` (**`2,697 LOC`**) and `native/immune/hi_core.c` (**`2,507 LOC`**).
- **Bash:** Root `install-hearthav.sh` is a **`4,292 LOC`** single-file shell script outside `HearthAV/` governance checks.
- **Governance Tooling Itself:** `HearthAV/tools/gen_docs.py` has grown to **`1,679 LOC`** (`CogC = 888`, `CC = 539`, max fn `extract_python_modules` `CogC = 145`).

---

## 5. Evolutionary Churn, Hidden Temporal Coupling & Red-Team Telemetry (`exp3_results.json`)

- **Commit Profile (`830` HearthAV non-merge commits):** Commit size median **`3` files**, `p90 = 14`, `p99 = 72`, `max = 225`. **`153` (`18.43%`)** span `>= 2` programming languages; **`103` (`12.41%`)** span `>= 2` subsystems.
- **Top Live Churn Files:** `HearthAV/docs/subsystems.json` (**`98` commits — #1 hotspot in the entire repo!**), `HearthAV/README.md` (`73`), `HearthAV/hearthav` (`54`), `src/audit_policy/guard.py` (`39`), `core/bins/hearthd/src/service.rs` (`36`), `core/crates/hearth-bpf/src/live.rs` (`25`), `tools/gen_docs.py` (`24`), `src/monitoring/hearth_mesh.py` (`23`).
- **Top Python Tornhill Hotspots (`Churn × CogC`, normalized 0–100):**
  1. `src/audit_policy/guard.py` — `39` commits × `CogC=931` (`score = 57.79`)
  2. `src/monitoring/hearth_mesh.py` — `23` commits × `CogC=725` (`score = 26.54`)
  3. `src/setup/setup_desktop.py` — `13` commits × `CogC=854` (`score = 17.67`)
  4. `src/hearthshell/hearthshell_translate.py` — `15` commits × `CogC=736` (`score = 17.57`)
  5. `src/hearthshell/hearthshell_translate_commands.py` — `10` commits × `CogC=1,082` (`score = 17.22`)
- **Hidden Temporal Coupling (`co >= 6`, `strength >= 0.35`, zero static import edge — `30` total live non-test pairs):**
  - **Inventory Tax (`5` pairs):** `subsystems.json ↔ guard.py` (`31` co-changes, `strength=0.795`), `subsystems.json ↔ hearthshell_sandbox_worker.py` (`15`, `0.882`), `guard.py ↔ hearthshell_sandbox_worker.py` (`15`, `0.882`), `subsystems.json ↔ hearthshell_translate.py` (`9`, `0.600`), `guard.py ↔ hearthshell_translate.py` (`9`, `0.600`).
  - **Cross-Language Parity Tax (`8` pairs):** `efuse.rs ↔ hearth_mesh.py` (`10`, `0.833`), `mesh/mod.rs ↔ hearth_mesh.py` (`10`, `0.769`), `service.rs ↔ hearth_mesh.py` (`10`, `0.435`), `efuse.rs ↔ hearth_mesh_rules.py` (`7`, `0.700`), `mesh/mod.rs ↔ hearth_mesh_rules.py` (`7`, `0.700`), `voi.rs ↔ hearth_mesh.py` (`6`, `0.750`), `voi.rs ↔ hearth_mesh_rules.py` (`6`, `0.750`), `hearth_maps.h ↔ sensor.bpf.c` (`6`, `0.400`).
  - **Hidden Logic Coupling (`17` pairs):** e.g. `setup_bootloader.py ↔ setup_selfprotect.py` (`6`, `1.000`), `setup_core.py ↔ setup_selfprotect.py` (`6`, `1.000`), `setup_bootloader.py ↔ setup_plan.py` (`8`, `0.800`), `hearthshell_translate_commands.py ↔ hearthshell_translate_tools.py` (`7`, `0.778`).
- **Red-Team Audit Convergence (Sessions 1–15, parsed from `CLI_AND_POLICY_SURFACE.md`):** Across the **`8` sessions** carrying both explicit round and RC-range counts (Sessions `5, 7, 8, 9, 12, 13, 14, 15`), HearthAV required **`37` independent Red-Team rounds** and closed **`224` Review Conditions (`RC`)** — mean **`4.62` rounds** and **`28.0` RCs per session** (peak: Session 8 `HearthSetup v1` with `9` rounds / `62` RCs).

---

## 6. TCB, Dual-Engine Parity, ABI Seams & State-Space Audit (`exp4_results.json`)

### 6.1 Privilege-Tier TCB Breakdown

| Privilege Tier | Python LOC | Rust LOC | C/eBPF LOC | Total LOC | Share |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`privileged-kernel`** | 9,883 | 126,651 | 13,363 | **149,897** | **46.01%** |
| `unprivileged-user` | 75,806 | 28,622 | 2,660 | 107,088 | 32.87% |
| `service-sandboxed` | 60,841 | 0 | 5,332 | 66,173 | 20.31% |
| `build-release` | 2,631 | 0 | 0 | 2,631 | 0.81% |
| **Total Classified Runtime** | **149,161** | **155,273** | **21,355** | **325,789** | **100.00%** |

*(Note: `1,873` LOC of C test files under `tests/` account for the delta between `23,228` total C/H LOC in `exp2` and `21,355` classified non-test runtime C/BPF LOC in `exp4`.)*

### 6.2 Dual-Engine Mirrors & Legacy Kernel Divergence

- **Python ↔ Rust/C/BPF Dual-Engine Surfaces:**
  - `HearthProbe`: `20,250` Py LOC (`19` files) ↔ `25,899` Rust LOC (`26` files)
  - `HearthMesh`: `4,591` Py LOC (`3` files) ↔ `8,040` Rust LOC (`7` files)
  - `HearthWall`: `636` Py LOC (`1` file) ↔ `16,078` Rust/BPF LOC (`28` files)
  - `Offline Forensics / Provenance / CrossView`: `7,724` Py LOC (`9` files) ↔ `51,015` Rust LOC (`52` files)
  - `HearthShell`: `49,949` Py LOC (`44` files) ↔ `4,791` C11 LOC (`7` files)
  - `HearthImmune`: `9,947` Py LOC (`8` files) ↔ `2,660` C11 LOC (`2` files)
- **Legacy vs. Unified eBPF Divergence (`difflib.SequenceMatcher`):**
  - `confinement/lsm/gate.bpf.c` (`1,110` LOC) vs `core/bpf/gate.bpf.c` (`1,190` LOC) → similarity **`0.512`**
  - `confinement/sensor/sensor.bpf.c` (`724` LOC) vs `core/bpf/sensor.bpf.c` (`1,172` LOC) → similarity **`0.502`**
  - Accompanied by **`6`** legacy confinement systemd units overlapping unified `hearthd` / `hearth-gate`.

### 6.3 Unverified Cross-Language ABI Seams & Manual Inventory Fan-Out

- **ABI Assert Coverage:** Of **`38`** C `_Static_assert` wire contracts, only **`2`** have a statically matched Rust `size_of` or Python `ctypes.sizeof` check (**`36 / 38 = 94.74%` unmatched** — `2` Rust `size_of`/`offset_of!` sites total, `1` Python `ctypes.sizeof` site total). Note: several Rust crates parse via manual little-endian slices (`from_le_bytes`) rather than `#[repr(C)]`, reducing raw UB risk but still lacking machine-checked field-offset parity with C headers.
- **Manual Inventory Sites (`11` files):** `subsystems.json` (`173` declared `py_modules`), `guard.py` (`86` `.py` string refs), `hearthshell_sandbox_worker.py` (`37` preloaded shell/probe imports), `recovery.py` (`30`), `build-setup.py` (`24`), `portable.py` (`1`), `build-offline.py` (`6`), `build-rescue.py` (`12`), `release-sign.py` (`0`), `test_source_bundle.py` (`45`), and `install-hearthav.sh` (`8`).
- **Configuration × Deployment State Space:** `16` preference keys yield **`2,359,296`** combinations × `1,620` environment states (`6` firewall profiles × `3` wall modes × `5` editions × `2` kernel net modes × `3` TPM2 profiles × `3` display backends) = **`3,822,059,520` (`10^9.58`)** reachable configurations.
