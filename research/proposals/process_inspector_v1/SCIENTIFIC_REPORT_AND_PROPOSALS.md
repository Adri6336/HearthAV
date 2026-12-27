# Scientific Research Report & Architectural Proposals: HearthAV On-Request Process Inspector (`HearthProc v1`)

**Program:** Pre-Session 9 Scientific Feasibility Study (`research/proposals/process_inspector_v1/`)  
**Date:** December 27, 2026  
**Environment:** Pop!_OS 22.04 LTS (`jammy`), kernel `7.2.15-76070215-generic` x86_64, Python 3.10+, live HearthAV modules (`hs_atlas.bin` C11 `mmap`, `HearthProbe v4/v5`, `HearthMem v1`, `HearthShell` C11 `escape_display` & Python AST analyzer)  
**Scope:** Pure research & empirical experimentation. **Zero production files under `HearthAV/` were modified.**

---

## 1. Abstract & Ethical Mandate

HearthAV is built to protect ordinary people and defenders on Linux locally—without uploading private data, without executing untrusted code, and without fabricating certainty. Designing an **on-request Process Inspector** that enumerates every active process and subprocess, pairs each with a **simple plain-English explanation**, deeply scans each for threats, allows **progressive expansion ("what it does & where it does it")**, and makes it **mathematically unlikely that any process comes up unexplained** requires resolving five hard engineering tensions simultaneously:

1. **Heavy-tailed vocabulary completeness** across thousands of distro executables, helper daemons (`/usr/libexec`), systemd/D-Bus/`.desktop` services, kernel threads, and unseen third-party software—without a cloud LLM.
2. **Identity-bound anti-masquerading** so attackers cannot fool explanations with `PR_SET_NAME` (`kworker/u16:2`), `TASK_COMM_LEN` 15-char truncation, `/tmp` daemon spoofing, unlinked/deleted binaries, `memfd_create` fileless binaries, `LD_PRELOAD` injection, anonymous RWX shellcode, or trusted-interpreter LOLBins (`python3 -c`).
3. **False reassurance prevention** so explanations never say *"safe"* or *"harmless"* when checks are incomplete, and always state *what was verified* and *what was not*.
4. **Zero-idle, low-latency, privacy-safe execution** with `0.0 J/hr` idle energy, sub-200 ms time-to-first-tree, zero `SIGSTOP` pauses, zero swap-in SSD wakeups, and `0%` secret leakage.
5. **Falsifiability under the scientific method** (HearthAV Laws 1–7, see [`research/SCIENTIFIC_METHODOLOGY_AND_TOOLKIT_GUIDE.md`](../../SCIENTIFIC_METHODOLOGY_AND_TOOLKIT_GUIDE.md)).

Across **five reproducible experiments** against this host's real filesystem (`2,511` merged-`/usr`-deduplicated unique executables, `2,723` installed Debian packages, `4,349` manpages, `369` systemd/D-Bus/desktop entries, `75` kernel threads, `30` subprocess patterns, `60` deep-scanned binaries, `200` readability samples, `12` hostile UI-spoofing payloads, and `12` live masquerading/twin processes), we empirically confirm what works, expose **five genuine weaknesses** in existing tools (`H1`, `H3` cold index, `H5` FPR on `ctypes.CDLL`, `H7` real OS binary FPs, and `H9` raw `\n` log forging), and deliver **six concrete proposals (`P1`–`P6`)** ready for formal Session 9 execution.

---

## 2. Mathematical Coverage Framework & Epistemic Tier Calculus

### 2.1 Why Static Dictionaries Cannot Guarantee Completeness (Empirical Proof)

On this host's `2,723` installed Debian packages (`/var/lib/dpkg/info/*.list`), `572` packages ship `2,830` executables under `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, and `/usr/libexec`. Fitting rank vs. executable count on log-log axes yields:

- **Zipf exponent:** $\alpha = 0.9945$ ($R^2 = 0.9555$, textbook match to Maillart et al., *Physical Review Letters* 101:218701, 2008).
- **Concentration:** Top 10 packages supply `25.27%` of executables; top 100 supply `65.94%`; the remaining `472` packages form a massive heavy tail.
- **Good-Turing sample coverage (Good, 1953):** With $n = 2,830$ observations and $f_1 = 237$ singleton packages ($f_2 = 101$), $\hat{C} = 1 - f_1/n = 0.9163$. An unseen-next probability of **$8.37\%$** means a *closed static dictionary* compiled on one host is mathematically guaranteed to hit unexplained binaries on other hosts.
- **Chao1 bias-corrected unseen estimate (Chao & Jost, 2012):** $\hat{S}_{\text{Chao1-bc}} = 846.18$ vs $572$ observed (`67.60%` of the broader ecosystem tail).
- **ELF `DT_NEEDED` shared libraries ($179$ sampled ELFs, $641$ links):** $181$ unique libraries, $f_1 = 123$ singletons, $f_2 = 27$ doubletons → Good-Turing $\hat{C} = 0.8081$ (**$19.19\%$** unseen probability for a single new library name!), Chao1-bc $= 448.96$.

**Implication:** Achieving a mathematically bounded near-zero unexplained rate **cannot** be solved by endlessly growing a single hand-curated static dictionary alone. It requires a **stratified open-ended cascade** that combines:
1. **Parametric Grammars** (exact generation over infinite families like `kworker/*`, `irq/*`, `jbd2/*`, Chromium/Firefox subprocess roles),
2. **Curated Offline Atlas** (`hs_atlas.bin` + process-domain extensions `hp_atlas.bin`),
3. **Live Local OS Metadata Oracles** (systemd, D-Bus, XDG `.desktop`, `man{1,8}`, `dpkg`/`rpm`/`pacman` databases), and
4. **Zero-Execution Structural Capability Synthesis** (always succeeds on any readable ELF or shebang script by inspecting headers, FDO package notes, `DT_NEEDED`, and interpreter type—guaranteeing **closed-world mathematical fallback** while honestly downgrading its epistemic tier!).

### 2.2 Epistemic Tier Calculus (`E0`–`E4`)

Every process explanation MUST carry an explicit epistemic tier so users never confuse a structural fallback with a verified identity:

| Tier | Source | Certainty Meaning | Example Phrasing |
| :---: | :--- | :--- | :--- |
| **`E0`** | Kernel invariant + verified OS metadata (`Kthread: 1` or `dpkg`/FDO-matched binary + `T1` atlas) | Highest static identity confidence | *"Verified system package `coreutils`; dictionary matched."* |
| **`E1`** | Live OS service/desktop/manpage oracle (`systemd`, `D-Bus`, `.desktop`, `man1`/`man8`) | Strong local metadata match | *"Local systemd service definition matched (`systemd-journald.service`)."* |
| **`E2`** | Package-manager short description (`dpkg` status / `rpm` / `pacman`) | Package-level intent (shared across binaries in same pkg) | *"Part of installed package `git`; individual helper binary not separately documented."* |
| **`E3`** | Zero-execution structural synthesis (ELF `DT_NEEDED`, FDO note, shebang script) | Observed capabilities only—**author intent unknown** | *"Unindexed x86_64 program using encrypted TLS and D-Bus messaging; not in local package database."* |
| **`E4`** | Unreadable / vanished / opaque format / cross-view discrepancy | Explicitly incomplete—**never reassure** | *"Could not read executable (exited, restricted permissions, or unknown format)."* |

---

## 3. Falsifiable Hypothesis Ledger (`H1`–`H9`)

Per HearthAV **Laws 1 & 2** (*falsifiable hypotheses before code; embrace `REJECTED` and `REVISED` verdicts*), every experimental hypothesis below records its null hypothesis $H_0$, acceptance gate, exact measured result, and verdict:

| ID | Hypothesis | Null Hypothesis ($H_0$) | Acceptance Gate | Measured Result | Verdict |
| :---: | :--- | :--- | :--- | :--- | :---: |
| **`H1`** | Existing `hs_atlas.bin` (`O0`, 2,171 cmds) alone achieves high coverage of real running-process executables (`>= 80%`). | `O0` covers `< 80%` due to missing daemons, `/usr/libexec`, and desktop apps. | `U_all` cov `>= 80%` | `U_bin` = **26.90%**, `U_libexec` = **2.32%**, `U_svc` = **10.40%**, `U_all` = **23.54%** (`CP95` unexp: `[74.75%, 78.11%]`). | **`REJECTED`** |
| **`H2`** | Stratified cascade `O5` (Atlas ∪ systemd/D-Bus/`.desktop` ∪ `man{1,8}` ∪ `dpkg` ∪ Tier-3 structural synthesis) + `O4` grammars achieves `>= 99.5%` coverage (`CP95` upper unexp `< 0.5%`). | Unexplained rate exceeds `0.5%` or Tier-3 fails on unseen held-out packages. | `U_all >= 99.5%` AND `CP95_hi <= 0.005` AND `O4 >= 95%` | `U_all` no-T3 = **99.88%** (`2,508/2,511`); with-T3 = **100.00%** (`CP95` unexp **`[0.0%, 0.147%]`**, `CP99` **`[0.0%, 0.211%]`**); held-out 20% masked = **100.00%** (`392/392`); `O4` kthreads = **100.00%** (`75/75`), subprocs = **100.00%** (`30/30`). | **`ACCEPTED`** |
| **`H3`** | Cold indexing of all local OS oracles completes in `< 500 ms` on demand without caching. | Uncached Python parsing of `/var/lib/dpkg/info/*.list` exceeds `500 ms`. | Total cold index `< 500 ms` | Service/D-Bus/`.desktop` = `109.24 ms`, manpage index = `60.49 ms`, **`dpkg` index = `2,221.38 ms`** → total **`2,391.11 ms`**. | **`REJECTED`** (requires persistent cache / Rust `hearth-provenance`) |
| **`H4`** | Live unprivileged `procfs` snapshotting achieves `100%` `pidfd`/TOCTOU pinning, cross-PID pipe/socket resolution, `< 200 ms` projected 250-proc tree, and `0%` secret leakage. | Snapshot exceeds `200 ms`, drops pipe/socket links, or leaks mock credentials. | `100%` pins, `0%` leak, 250-proc `< 200 ms` | `pidfd` **7/7**, TOCTOU **7/7**, `Kthread: 0` **7/7**, pipe peers **1/1**, TCP LISTEN **1/1**, TCP ESTABLISHED **2/2**, temp file attributed **`true`**, leaked secrets **`0/3 (0.0%)`**, projected 250-proc = **`117.71 ms`**. | **`ACCEPTED`** |
| **`H5`** | Identity-verified `M_verified` beats naive `comm` (`M_naive`) on masquerading/injection (`>= 95%` detection, `0%` false reassurance) with `0%` benign-twin FPR. | `M_verified` misses stealth vectors OR triggers FPs on benign twins. | Det `>= 95%` AND FRR `= 0%` AND Twin FPR `= 0%` | Run 1: `71.43%` (caught `os.fexecve`, `TASK_COMM_LEN=15`, `signals` key). Run 2: `75.0%` (`hs_py` API name + `systemd-*`). Run 3: Det = **100.0% (8/8)**, FRR = **0.0%** vs `M_naive` **0.0% det / 100.0% FRR**, **BUT Twin FPR = 25.0% (1/4)** (`TWIN_3_BENIGN_PRCTL` flagged by `hearthshell_python_ast` as `ENV_HOOK_OR_MEMORY_LOADER:CRITICAL`). | **`REVISED`** (add `prctl(PR_SET_NAME)` benign discriminator + `HearthProbe` Python AST fusion) |
| **`H6`** | Two-pass inode-deduplicated streaming (`S1`) delivers TTFT `< 200 ms`, `>= 2×` dedup speedup, `>= 2×` DRAM energy reduction, and `0 J/hr` idle cost vs naive `S0`. | `S1` fails to beat `S0` by `>= 2×` or TTFT exceeds `200 ms`. | TTFT `< 200 ms`, speedup `>= 2×`, energy `>= 2×` | TTFT **`7,543.6 → 87.5 ms` (`86.2×`)**; TTDC 1-thread **`3,635.6 ms` (`2.07×`)**, 4-worker projected **`1,136.1 ms` (`6.64×`)**; DRAM energy **`0.01428 → 0.00697 J` (`2.05×` lower)**; idle = **`0.0 J/hr`**. | **`ACCEPTED`** |
| **`H7`** | Unmodified `hearthprobe.scan_file` produces `0%` `T3`/`T4` false positives across 60 random real Pop!_OS system executables. | Legitimate OS binaries trigger `T3`/`T4` static heuristics without provenance context. | `0/60` (`0%`) at `T3`/`T4` | **`2/60` (`3.33%`)** flagged: `/usr/bin/pop-system-updater` (`T4`, `elf.raw_syscall_injection`) & `/usr/bin/gnome-shell-perf-tool` (`T3`, `ACG_STAGED_REMOTE_EXEC`). | **`REJECTED`** (must fuse `dpkg`/FDO provenance context before alarming!) |
| **`H8`** | Deterministic plain-English realization lowers FKGL to `<= 7.0`, cuts unexplained acronyms to `0.0/100w`, achieves `5/5` completeness, and hits `0` forbidden reassurance phrases. | FKGL stays `> 7.0`, acronyms leak, completeness `< 5/5`, or reassurance slips in. | FKGL `<= 7`, acr `0`, comp `5/5`, reassur `0` | Raw OS → Plain: FKGL **`9.54 → 6.23`** (p90 `14.69 → 8.10`), FRE **`36.56 → 70.39`**, acronyms **`0.65 → 0.00/100w`**, completeness **`0.37 → 5.00/5.00`**, forbidden reassurance hits = **`0`**. | **`ACCEPTED`** |
| **`H9`** | Raw `hs_lex.escape_display(..., escape_pango_xml=True)` alone neutralizes `100%` (12/12) of hostile UI-spoofing payloads including `\n`/`\r`/`\t`. | One or more control chars pass through raw `escape_display()`. | `12/12` (`100%`) | **`11/12` (`91.67%`)** — `newline_log_forge` (`cron\n[OK] Verified by HearthAV`) preserved literal `\n` (`flags: 0`). | **`REJECTED`** (single-line UI fields MUST wrap `escape_display` with explicit LF/CR/TAB flattening, matching `hearthshell_nlg.safe_lit()`!) |

**Summary:** 4 `ACCEPTED` (`H2`, `H4`, `H6`, `H8`), 4 `REJECTED` (`H1`, `H3`, `H7`, `H9`), 1 `REVISED` (`H5`). Every single rejection revealed a concrete engineering requirement that prevents real production bugs.

---

## 4. Detailed Empirical Results

### 4.1 Experiment 1 — Corpus Coverage & Statistical Bounds (`reports/exp1_results.json`)

| Universe ($n$, merged-`/usr` dedup) | `O0` Atlas | `O1` `man{1,8}` | `O2` Svc/Desk | `O3` `dpkg` | `O5` No T3 | `O5` + T3 | `CP95` Unexp. CI (`O5`+T3) | `CP99` Unexp. CI (`O5`+T3) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`U_bin`** (`/usr/bin`, `/usr/sbin`, $n=2,175$) | 26.90% | 90.39% | 5.89% | 99.82% | 99.86% | **100.00%** | `[0.0000, 0.0017]` | `[0.0000, 0.0024]` |
| **`U_libexec`** (`/usr/libexec` & `/usr/lib/*`, $n=302$) | 2.32% | 26.16% | 45.03% | 100.00% | 100.00% | **100.00%** | `[0.0000, 0.0121]` | `[0.0000, 0.0174]` |
| **`U_svc`** (systemd/D-Bus/`.desktop`, $n=298$) | 10.40% | 46.98% | 100.00% | 96.98% | 100.00% | **100.00%** | `[0.0000, 0.0123]` | `[0.0000, 0.0176]` |
| **`U_all`** (combined unique, $n=2,511$) | 23.54% | 81.44% | 11.91% | 99.48% | 99.88% | **100.00%** | **`[0.0000, 0.0015]`** | **`[0.0000, 0.0021]`** |
| **`U_held_out`** (20% pkg masked, $n=392$) | 20.66% | 0.00% | 0.00% | 0.00% | 20.66% | **100.00%** | `[0.0000, 0.0094]` | `[0.0000, 0.0134]` |
| **`U_kthread`** (kernel threads, $n=75$) | — | — | — | — | — | **100.00%** (`O4`) | `[0.0000, 0.0480]` | — |
| **`U_subproc`** (subprocess roles, $n=30$) | — | — | — | — | — | **100.00%** (`O4`) | `[0.0000, 0.1157]` | — |

**Key Observations:**
- **Oracle tier distribution on `U_all` ($n=2,511$):** `T1_atlas`: `591` (`23.5%`), `T2a_svc_desktop`: `267` (`10.6%`), `T2b_manpage`: `1,352` (`53.8%`), `T2c_dpkg`: `298` (`11.9%`), `T3_structural`: `3` (`0.12%` — 2 static/libc ELFs, 1 shebang script).
- **20% held-out generalization ($n=392$):** When ALL OS metadata (`man`, `systemd`, `desktop`, `dpkg`) is masked out to simulate newly installed unindexed software, Tier-3 structural synthesis classifies **all `311/311` missed executables** (`116` ELF `DT_NEEDED` capability profiles, `97` static/libc ELFs, `98` shebang scripts) at mean `6.17 ms` per unseen binary (only called on rare cache misses!).
- **Lookup latencies:** `hs_atlas.bin` C11 `mmap` pure lookup = **`2.85 µs`** (`456,087 B`); `O2` service/desktop = `0.19 µs`; `O1` manpage index = `0.30 µs`; `O3` `dpkg` index = `0.38 µs`; `parse_manpage_bytes()` verified **`111/120` (`92.5%`)** real gzipped manpages cleanly.
- **Cold indexing bottleneck:** `dpkg` index took **`2,221.38 ms`** in Python (vs `109.24 ms` services + `60.49 ms` manpages) because it scanned `*.list` files covering `102,677` paths. Solution: persist an mtime-keyed compact SQLite/binary cache invalidated only when `/var/lib/dpkg/status` mtime changes (or reuse Rust `hearth-provenance`).
- **Scope Caveat (Law 7):** The `CP95` upper bound of `0.15%` (`1.5` per `1,000`) applies to *known filesystem executables on Pop!_OS 22.04*. On non-Debian distros (Fedora RPM, Arch `pacman`, NixOS, Flatpak, AppImage), `O3` must be replaced by distro-native read-only package adapters (`rpm` SQLite/BerkeleyDB, `pacman` desc files, Flatpak `metadata`, AppImage `.desktop`) while keeping Tier-3 structural fallback universal.

### 4.2 Experiment 2 — Live Process Tree & Spatial Telemetry (`reports/exp2_results.json`)

On a live spawned benign multi-process subtree (`7` PIDs: `bash` pipeline producer/consumer, loopback TCP server/client, file-I/O worker in temp workspace, and secret-bearing worker with mock `--token`, `Bearer` JWT, and `AWS_SECRET_ACCESS_KEY`):

| Metric | Measured Value |
| :--- | :--- |
| `/proc/net/{tcp,tcp6,udp,unix}` parse | `5.101 ms` |
| Per-PID snapshot latency (mean / p50 / p95) | **`450.4 µs`** / `405.6 µs` / `807.3 µs` |
| Projected 250-process full desktop tree | **`117.71 ms`** |
| `pidfd_open()` & TOCTOU `starttime_ticks` pin | **`7/7` (100%)** |
| Linux 6.4+ `Kthread: 0` verification | **`7/7` (100%)** |
| Cross-PID `pipe:[inode]` peer edges resolved | **`1/1`** (links producer PID ↔ consumer PID!) |
| TCP socket inode correlation (`LISTEN` / `ESTABLISHED`) | **`1`** LISTEN / **`2`** ESTABLISHED (both client & server!) |
| Open workspace file attributed (`temp_workspace`) | **`true`** |
| CLI secret redactions / Env sensitive keys (names counted only) | `2` / `22` |
| Mock secret markers leaked anywhere in output JSON | **`0/3` (`0.0%`)** |

### 4.3 Experiment 3 — Adversarial Masquerading & False Reassurance (`reports/exp3_results.json`)

| Case ID | Scenario | `M_naive` | `M_verified` | Triggered Evidence & MITRE |
| :--- | :--- | :---: | :---: | :--- |
| `ADV_1_KTHREAD_MASQ` | `PR_SET_NAME` → `kworker/u16:2` | ❌ Miss | ✅ Caught | `masquerade.kthread_spoof` (`T1036.004`), `lotl.python_ast_payload` |
| `ADV_2_DAEMON_SPOOF` | `/tmp/systemd-journald` | ❌ Miss | ✅ Caught | `masquerade.daemon_untrusted_exe_path` (`T1036.005`) |
| `ADV_3_LOTL_WRAPPER` | `python3` + inert revshell (`198.51.100.10:4444`) | ❌ Miss | ✅ Caught* | `lotl.python_ast_payload` (`T1059.006`) — ***`HearthProbe` returned `T0`!** |
| `ADV_4_DELETED_EXE` | Live unlinked binary `(deleted)` | ❌ Miss | ✅ Caught | `exec.deleted_unlinked_binary` (`T1070.004`), `mem.deleted_running_exe` |
| `ADV_5_MEMFD_EXEC` | Live `memfd_create` + `execve(fd)` as `systemd-udevd` | ❌ Miss | ✅ Caught | `exec.fileless_memfd` (`T1620`), `masquerade.daemon_untrusted_exe_path`, `mem.memfd_fileless_exec` |
| `ADV_6_LD_PRELOAD` | `LD_PRELOAD=/tmp/.../injected_test.so` | ❌ Miss | ✅ Caught | `inject.untrusted_ld_preload` (`T1574.006`), `inject.untrusted_so_mapped`, `mem.rogue_shared_object` |
| `ADV_7_ANON_RWX_SYSCALL_STUB` | Anon `RWX` page + inert x86-64 `syscall` bytes | ❌ Miss | ✅ Caught | `mem.anon_exec_raw_syscalls` (`HearthMem v1` Tier 1 `process_vm_readv`!) |
| `ADV_8_SHELL_AS_DAEMON` | `/tmp/systemd-networkd` (15-char `comm` truncation!) | ❌ Miss | ✅ Caught | `masquerade.daemon_untrusted_exe_path` (`T1036.005`) |
| `TWIN_1_SH_SYMLINK` | Legitimate `/bin/sh -> dash` | ✅ Clean | ✅ Clean | `[]` |
| `TWIN_2_BENIGN_PYTHON` | Legitimate `python3 -c "import time; time.sleep(20)"` | ✅ Clean | ✅ Clean | `[]` |
| `TWIN_3_BENIGN_PRCTL` | Legitimate `worker-io-0` thread rename via `ctypes.prctl` | ✅ Clean | ⚠️ **FP** | `lotl.python_ast_payload` (`ENV_HOOK_OR_MEMORY_LOADER:CRITICAL`) |
| `TWIN_4_BENIGN_LIBFFI` | Legitimate `ctypes.CFUNCTYPE` (`libffi` trampoline) | ✅ Clean | ✅ Clean | `[]` (`HearthMem` JIT discriminator worked!) |

**Critical Scientific Takeaways:**
- **`M_naive` had `100%` false reassurance** across all 8 real-world stealth scenarios.
- **Engine complementarity proved empirically:** `HearthProbe` alone returned `T0` on `ADV_3_LOTL_WRAPPER` (`socket.connect` + `dup2` + `subprocess.call(['/bin/sh', '-i'])`), while `hearthshell_python_ast.analyze_python_code()` immediately flagged `REVERSE_OR_BIND_SHELL:CRITICAL` with exact IOC `198.51.100.10:4444`.
- **Kernel truncation trap caught:** `systemd-networkd` (16 chars) truncates to `systemd-network` (15 chars) in `/proc/<pid>/comm` (`TASK_COMM_LEN = 16`). Masquerade checks **must** inspect truncated prefixes, `argv[0]`, and kernel-resolved `/proc/<pid>/exe`.
- **False-positive root cause exposed (`TWIN_3_BENIGN_PRCTL`):** `hearthshell_python_ast` flags `ctypes.CDLL(None).prctl(...)` identically to offensive memory loaders (`ENV_HOOK_OR_MEMORY_LOADER:CRITICAL`). Session 9 should narrow `prctl(PR_SET_NAME)` when the target name is non-spoofing.

### 4.4 Experiment 4 — Deep Threat Scan Latency, Dedup & Energy (`reports/exp4_results.json`)

Across `60` stratified real executables (`20` small ELF `<100 KiB`, `20` medium `100 KiB–2 MiB`, `10` large `>2 MiB`, `10` shebang scripts):

- **`hearthprobe.scan_file`:** mean **`15.79 ms`**, p50 `5.01 ms`, p95 `74.80 ms`, p99/max `126.87 ms`.
- **`hearthshell_binary_explain.explain_binary_bytes`:** mean **`24.84 ms`**, p50 `10.00 ms`, p95 `95.61 ms`, max `125.49 ms`.
- **`HearthMem v1` (`LiveMemoryInspector.inspect_pid`):** cold mean **`15.25 ms`** (`2.20 / 43.02 / 0.52 ms`), warm repeat mean **`0.051 ms`** (`299×` speedup via VMA-epoch skip!).
- **250-Process Desktop Model** (`115` kernel threads, `135` user processes sharing `65` unique binaries):

| Strategy | Time-to-First-Tree (TTFT) | Total Deep Complete (TTDC) | DRAM Bytes Read | Horowitz DRAM Energy | Idle Energy |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`S0` Naive Per-PID Sequential** | `7,543.6 ms` | `7,543.6 ms` | `170.28 MiB` | `0.01428 J` | `0.0 J/hr` |
| **`S1` Two-Pass Dedup Streaming (1T)** | **`87.5 ms` (`86.2×`)** | `3,635.6 ms` (`2.07×`) | `83.08 MiB` | `0.00697 J` (`2.05×`) | `0.0 J/hr` |
| **`S1` Two-Pass Dedup Streaming (4-worker)** | **`87.5 ms` (`86.2×`)** | **`1,136.1 ms` (`6.64×`)** | `83.08 MiB` | `0.00697 J` (`2.05×`) | `0.0 J/hr` |

- **Empirical Host False-Positive Finding:** `2/60` legitimate Pop!_OS binaries triggered high static scores:
  - `/usr/bin/pop-system-updater` (`7.3 MiB` ELF) → `T4` (`score 9.0`, `elf.raw_syscall_injection`: `ptrace + process_vm_writev` stub coincidence).
  - `/usr/bin/gnome-shell-perf-tool` (`10.6 KiB` script) → `T3` (`score 8.0`, `ACG_STAGED_REMOTE_EXEC`: legitimate `http.client` + `os.execve`/`subprocess`).
  - **Architectural Lesson:** Do NOT suppress these findings blindly—instead, display **both** the static finding AND the `dpkg` package provenance side by side (*"Verified Pop!_OS package `pop-system-updater`; static analyzer matched raw syscall patterns — review context"*), preventing both alert fatigue (*Crying Wolf*, Sunshine et al., 2009) and blind-spot suppression!

### 4.5 Experiment 5 — Plain-English Readability & UI-Spoofing Defense (`reports/exp5_results.json`)

| Metric (`n = 200` real host items) | Raw OS Metadata | Deterministic Plain-English Realizer | Delta |
| :--- | :---: | :---: | :---: |
| **Flesch-Kincaid Grade Level (mean / p90)** | `9.54` / `14.69` | **`6.23` / `8.10`** | **`-3.31` grades** |
| **Flesch Reading Ease (mean / median)** | `36.56` / `34.59` | **`70.39` / `70.92`** | **`+33.83` pts** |
| **Unexplained Acronyms per 100 words** | `0.65` | **`0.00`** | **`-100%`** |
| **5-Question Completeness (out of 5)** | `0.37` | **`5.00`** | **`+4.63`** |
| **Forbidden Reassurance Phrases** | — | **`0`** | Guaranteed |
| **UI-Spoofing Neutralization (`n = 12`)** | — | **`11/12` raw `escape_display`** | Must add LF/CR/TAB flattening → **`12/12`** |

---

## 5. Six Architectural & Research Proposals (`P1`–`P6`)

```mermaid
flowchart TD
    Click["User clicks 'Inspect Processes' (On-Request · 0 J/hr Idle)"] --> P1["Pass 1 (~88 ms): procfs PPID tree + pidfd pin + Kthread/Cap/Seccomp + net/pipe inodes"]
    P1 --> UI0["GTK 3 Tree Immediately Interactive (Zoom-0 Plain English + Redacted Fields)"]
    P1 --> Dedup["Inode/SHA-256 Deduplication & Risk-First Priority Queue"]
    Dedup --> T0["O4 Parametric Grammars (kthreads, browser/app subprocess roles)"]
    Dedup --> T1["hp_atlas.bin / hs_atlas.bin (C11 mmap, ~2.8 µs)"]
    Dedup --> T2["Cached Local OS Oracles (systemd, D-Bus, .desktop, man1/8, dpkg/rpm/pacman)"]
    Dedup --> T3["Zero-Exec Structural Synthesis (FDO note, DT_NEEDED, shebang)"]
    Dedup --> Scan["Pass 2 (~1.1 s 4w): HearthMem v1 + HearthProbe + HearthShell AST + Provenance Fusion"]
    Scan --> UI1["Progressive Live Row Badges & Expandable Zoom-1/Zoom-2 ('What & Where' + Proof Tree)"]
    Opt["Optional hearthd eBPF iter/task"] -. "Cross-view hidden-PID delta" .-> Scan
```

### Proposal `P1` — Stratified 5-Tier Process Vocabulary & Identity Engine (`hp_atlas.bin` + Local Cache)
- Extend the C11 `mmap` atlas pattern (`hs_atlas.bin`, `2.85 µs` lookup) with a dedicated compact **Process Vocabulary Atlas** covering core desktop/system daemons, Flatpak/Snap portals, browser/Electron/Firefox/JVM/container workers, and parametric kernel-thread grammars (Linux 6.4–7.x).
- Add a **read-only, distro-aware local OS metadata oracle** (Debian `dpkg` + `systemd` + D-Bus + XDG `.desktop` + `man{1,8}`; pluggable read-only readers for RPM/pacman/Flatpak in Session 9) backed by an **mtime-keyed owner-only cache** (`~/.cache/hearthav/proc_vocab.sqlite` or binary index) so warm startup drops from `2,221 ms` to **`< 20 ms`**.
- Wire **Tier-3 zero-execution structural synthesis** (`explain_binary_bytes` FDO note + `DT_NEEDED` capability inference + shebang interpreter) as the universal mathematical floor so *every* readable binary gets a truthful, non-hallucinated plain-English summary tagged with its exact epistemic tier (`E0`–`E4`).

### Proposal `P2` — Identity-Verified Multi-Engine Threat Fusion & Anti-Masquerading
- Fuse **all four** complementary local signals per unique executable/process:
  1. **Kernel Identity & Provenance:** `Kthread:` flag (Linux 6.4+), `ppid`, kernel-resolved `/proc/<pid>/exe`, `TASK_COMM_LEN` 15-char truncation prefix matching, `(deleted)` / `/memfd:` detection, `dpkg`/FDO note verification.
  2. **Live Memory (`HearthMem v1`):** Resident-only zero-`SIGSTOP` `pagemap` CoW-scar, rogue `.so`, `memfd`, anonymous RWX shellcode vs `libffi`/JIT discriminator.
  3. **Static Binary (`HearthProbe v4/v5`):** Cached per `(dev, ino, mtime, size)` / SHA-256 on `/proc/<pid>/exe`, presenting package provenance alongside static hits (eliminating blind panic on `pop-system-updater`-style `T4` coincidences!).
  4. **Interpreter Payload (`HearthShell` AST):** Inspect invoked `-c` / script arguments for `python3`/`bash`/`node` via `hearthshell_python_ast` + `hearthshell_deobf` — with a **benign `prctl(PR_SET_NAME)` refinement** to eliminate `TWIN_3_BENIGN_PRCTL` FP!
- Optional read-only **`hearthd` cross-view bridge:** When `hearthd` is running, compare `procfs` PIDs against `iter/task` (`audit_tasks` / `hw_verify_task`) to flag hidden tasks (`Strider GhostBuster` invariant). When absent, show an explicit epistemic note (*"procfs view only"*).

### Proposal `P3` — On-Request Two-Pass Streaming Pipeline (`0 J/hr` Idle)
- **Strictly user-triggered** (zero background timers, zero battery drain when closed).
- **Pass 1 (`< 120 ms`):** Snapshot `/proc/<pid>/{stat,status,exe,cwd,cmdline,fd,fdinfo}`, `/proc/net/{tcp,tcp6,udp,unix}`, pin via `os.pidfd_open` + `(pid, starttime_ticks, exe_dev_ino)`, resolve pipe peer edges, redact secrets (`cmdline` regex redactor + `environ` key-presence-only policy), and render the full interactive tree immediately.
- **Pass 2 (`~1.1 s` projected with 4 workers, streaming):** Sort unique executables **risk-first** (1. masquerades/`memfd`/deleted/`/tmp`/`LD_PRELOAD`; 2. unowned scripts/interpreters with network sockets; 3. unowned user binaries; 4. `dpkg`-verified daemons/apps; skip `HearthProbe` on `Kthread: 1`), run deep checks once per unique inode/SHA-256, and progressively update row badges on the GTK main loop via `GLib.idle_add`.
- **Single-line sanitization helper:** Wrap `hs_lex.escape_display(..., escape_pango_xml=True)` with mandatory `\n → [LF]`, `\r → [CR]`, `\t → [TAB]` flattening (closing the `H9` gap).

### Proposal `P4` — Progressive-Disclosure Expandable GTK 3 UX (C-HIP & Miller 2019)
- Add a **"Processes"** navigation entry under `TOOLS` in `HearthAV/src/desktop_ui/desktop.py`, matching HearthAV's 7 themes (`alloy.py`).
- **Idle state:** Clean prompt + **"Inspect Running Processes"** button (zero automatic scanning on tab open or app launch).
- **3-Level Expandable Hierarchy (Reiter & Dale 2000 + Progressive Disclosure):**
  - **Zoom-0 (Tree Row):** Plain-English 1-sentence summary (target FKGL `<= 6.5`), parent→child indentation, risk badge (color + icon + text), epistemic chip (`E0`–`E4`), and quick filter chips (*All / Needs Review / Network / Unverified / Kernel*).
  - **Zoom-1 (Expanded "What & Where"):** Lineage trail, working directory, open files grouped by semantic bucket (`Home`, `Temp`, `System`, `Devices`), active TCP/UDP/Unix endpoints (`LISTEN`/`ESTABLISHED`), linked pipe peers (`writes to PID X`), security posture (`NoNewPrivs`, `Seccomp`, `CapEff`, `TracerPid`), and *why flagged instead of routine* (contrastive, Miller 2019).
  - **Zoom-2 (Evidence & Proof Drawer):** Raw redacted `argv`, `/proc/<pid>/exe` SHA-256, `dpkg`/FDO note metadata, `HearthMem v1` VMA findings, `HearthProbe`/`HearthShell` finding codes + MITRE IDs, and an explicit **"What Was NOT Checked"** disclosure box (`0` forbidden reassurance phrases).

### Proposal `P5` — Privilege, Privacy & Modularity Integration Contract
- **Unprivileged-first:** Works cleanly under default `kernel.yama.ptrace_scope = 1` with **zero root capabilities** (uses `HearthMem v1` Plane-B graceful degradation and clearly labels `Plane-B: metadata/pagemap only`).
- **Flat `HearthAV/src/` layout & strict downward DAG** (zero cycles, `< 2,000` LOC per module, 100% docstrings, registered in `subsystems.json`, `guard.py`, `build-setup.py`):
  - `HearthAV/src/monitoring/proc_inspect_rules.py` — Pure Layer-1 leaf: parametric kthread/subprocess grammars, jargon glossing, secret redactor, single-line `escape_display` wrapper, epistemic tier logic, anti-reassurance guard.
  - `HearthAV/src/monitoring/proc_inspect_vocab.py` — Layer-1/2: mtime-cached local OS oracle (`systemd`, D-Bus, `.desktop`, `man{1,8}`, `dpkg`) + Tier-3 structural synthesizer (`explain_binary_bytes`).
  - `HearthAV/src/monitoring/proc_inspect.py` — Layer-2 coordinator: two-pass TOCTOU-pinned snapshotter, pipe/socket correlation, inode-dedup worker pool, fusion over `HearthMem`, `HearthProbe`, `HearthShell` AST, optional `hearthd` cross-view adapter.
  - `HearthAV/src/desktop_ui/desktop_processes.py` — Thin GTK 3 `ProcessesPageMixin` attached to `desktop.Window`.

### Proposal `P6` — Session 9 Formal Verification Roadmap (`research/proc_inspector_v1/`)
Before graduating any code into `HearthAV/`, execute a full HearthAV Session 9 following Laws 1–7 inside the air-gapped KVM VM lab (`HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py`):

1. **8 Quantitative Gates (`DEFENSE_METRICS_SPEC.md`):**
   - `VCR` (Vocabulary Coverage Rate across Debian + synthetic RPM/Flatpak/unseen bins): `>= 99.8%` (`CP95` upper unexp `<= 0.5%`).
   - `MDR` (Masquerading & Stealth Detection Rate across 25+ unseen vectors): `>= 99.0%`.
   - `BTFR` (Benign Twin False-Positive Rate incl. `prctl`, `libffi`, `pop-system-updater`-class ELFs): `0.0%` uncontextualized alarms.
   - `FRR` (False Reassurance Rate): `0.0%` (`0` forbidden phrases; `100%` explicit epistemic badges).
   - `SLR` (Secret Leakage Rate across CLI/env/mem fixtures): `0.0%`.
   - `SPL` (Snapshot Latency on 250-proc VM load): `TTFT <= 200 ms`, `TTDC <= 2,000 ms`, `0.0 J/hr` idle.
   - `RQ` (Readability Quality): Mean `FKGL <= 7.0`, `0.0` unexplained acronyms/100w, `5/5` completeness.
   - `UIINJ` (Hostile Pango/BiDi/ANSI/LF/CR/TAB Neutralization): `100.0%` (incl. `newline_log_forge`).
2. **Independent Read-Only Red-Team Wargame (Laws 4 & 5):** SHA-256-disjoint probes testing `TOCTOU` PID reuse races, `/proc` symlink loops, 10k-FD exhaustion bombs, `ptrace_scope=1` degradation, hostile `systemd`/`dpkg` metadata injection, and 12 unseen generalization variants.
3. **Human Comprehension Study Protocol:** Small paired evaluation (raw `htop`/`ps` vs `HearthProc v1` Zoom-0/1/2) measuring identification accuracy of 3 spoofed processes, comprehension of benign system processes, and calibrated trust (no blind "all clear" clicks).

---

## 6. Reproducibility & Raw Artifacts

All scripts and exact JSON telemetry outputs live in `research/proposals/process_inspector_v1/`:
- [`LITERATURE_REVIEW.md`](LITERATURE_REVIEW.md) — 30 verified peer-reviewed & specification references
- [`experiments/exp1_corpus_coverage.py`](experiments/exp1_corpus_coverage.py) → [`reports/exp1_results.json`](reports/exp1_results.json)
- [`experiments/exp2_live_proc_inspection.py`](experiments/exp2_live_proc_inspection.py) → [`reports/exp2_results.json`](reports/exp2_results.json)
- [`experiments/exp3_masquerading_falsification.py`](experiments/exp3_masquerading_falsification.py) → [`reports/exp3_results.json`](reports/exp3_results.json)
- [`experiments/exp4_deep_scan_latency.py`](experiments/exp4_deep_scan_latency.py) → [`reports/exp4_results.json`](reports/exp4_results.json)
- [`experiments/exp5_explanation_quality.py`](experiments/exp5_explanation_quality.py) → [`reports/exp5_results.json`](reports/exp5_results.json)

To re-run all five experiments offline without modifying `HearthAV/`:
```sh
python3 research/proposals/process_inspector_v1/experiments/exp1_corpus_coverage.py
python3 research/proposals/process_inspector_v1/experiments/exp2_live_proc_inspection.py
python3 research/proposals/process_inspector_v1/experiments/exp3_masquerading_falsification.py
python3 research/proposals/process_inspector_v1/experiments/exp4_deep_scan_latency.py
python3 research/proposals/process_inspector_v1/experiments/exp5_explanation_quality.py
```
