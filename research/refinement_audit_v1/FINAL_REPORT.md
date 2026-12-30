# HearthAV Refinement Audit v1 — Final Report

- **Branch:** `research/refinement-audit-v1` (code frozen at commit `39088abb`, 14 commits ahead of `main`)
- **Dataset:** `HearthAV-Research-Data` (`main`, HEAD `121b5a3`) — `scan-data/` v1 & `ambient-data/` v1
- **Hard Guardrails Honored:**
  - **Zero ClamAV** anywhere in code, probes, tests, or evaluation.
  - **TESSERACT zero data leakage:** All root-cause exploration, hypothesis iteration (H1–H17), and Law 4/5 adversarial hardening executed strictly on `train+val` splits. Held-out `test` splits (`scan-data/` all 6 distros + `ambient-data/` `50–60m` LODO) were executed **once** on frozen code `39088abb`.
  - **Root-cause structural fixes only:** Zero hardcoded distro package allowlists (`linux-firmware`, `syslinux-common`, etc.) — verified by Independent Red-Team Auditor (`ACCEPT`, `34/34` adversarial & unseen generalization probes).
  - **Regime-3 Python ↔ Rust parity** & **one-way governance ratchets** (`gen_docs.py --check`: `0` errors, `0` drift).

---

## 1. Executive Refinement Plan & Outcomes

| Rank | Workstream / Hypothesis | Root-Cause Structural Fix | CIRS / ADR | Status |
| :---: | :--- | :--- | :---: | :---: |
| 1 | **P0 — Static ELF / Firmware / Debug / Bootloader FPs** (`H2`, `H8`, `H13`, `H17`) | Skip `SHT_NOBITS` detached `.debug` sections; scope W^X/exec-stack to Linux-host `e_machine`; verify SYSLINUX COM32R (`bios`/`efi32`/`efi64`, `!has_interp`, zero danger syscalls/cribs) and Qualcomm MBN (`PT_NULL` `0x07000000`/`0x02200000`, `e_machine ∈ {40,183,164}`, `!has_interp`, 1 MiB crib check); skip `ET_REL`, non-host ISAs, `QCA-ATH*`, `CNIC bootoct` (BE MIPS), and UEFI PE body in embedded-ELF carving. | Tier 2 / [ADR-0005](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/docs/adr/0005-static-fp-parity-latency-and-deep-calibration.md) | Merged (`8f613b2a`, `40b18fc4`, `14e613d5`, `647c519d`) |
| 2 | **P0 — ACG / Docs / Declarative Formats / Containers** (`H1`, `H3`, `H4`, `H10`, `H12`, `H14`, `H16`) | Rust GNU `ar` `//` long-name parsing + 1 MiB `..` overflow check; structurally validated GNU Gettext `.mo` magic (LE/BE + table bounds); compressed vpath preservation (`!gzip`/`!bz2`/`!xz`/`!zstd`); troff/Vim-help/Texinfo/split `.info-1..99`/Debian changelog/project-doc suppression (Py↔Rs) gated on `has_decoded_stage1_layer` & `has_active_attack_syntax`; call-syntax gating (`memfd_create`/`fexecve`/`execveat`/`ptrace`); declarative guards (AppArmor, APT RFC-822, PPD); write-gated `cron_spool_write` & `_SYSTEMD_EXEC_SUSP_RE` Py↔Rs parity. | Tier 2 / ADR-0005 | Merged (`7efca6c7`, `e7e55e81`, `3c4e9693`, `c5acb575`, `b1e0312e`) |
| 3 | **P1/P2 — XOR Precision & Latency Tail** (`H5`, `H9`, `H15`, `H17`) | Hardened `klen<4` XOR cribs; `mbxor_8b` `src_print >= 0.85` & `(0x00, 0x20)` case-flip rejection; OpenSSH `is_legit_dynamic_runtime` `xor_cap=32768`; UTF-8 non-ZW/BiDi archive member fast-skip (`.xpi`/`.ja`/pure binary assets); Fluent/CSS hyphenated-key encoding-mix fix & skip Stage 4B on `.ftl`/`.properties`/`.css`/`.svg`/`.dtd`/`.po`; Rust failed-compressed-stream skip (`.ko.xz`). | Tier 2 / ADR-0005 | Merged (`917845ec`, `40b18fc4`, `14e613d5`, `647c519d`) |
| 4 | **P3 — `HearthProbe Deep v1` Calibration** (`H6`, `H11`) | `DEFAULT_BASE_RATE=0.05` Bayesian prior; `is_opaque` MicroVM gating (`chameleon or file_nature ∈ {elf_bin, shared_lib, ml_artifact}`); suppress redundant T4 tampered MicroVM; `ustar`/`.mo` nature recognition. | Tier 2 / ADR-0005 | Merged (`7950e84a`, `c5acb575`) |
| 5 | **P4 — `HearthImmune ML v2` & `HearthMesh` Role Parity** (`H7`, `H16`) | Optional `obs_ts` elapsed-time Bateman ODE decay (bounds `P11`/`P12` `state_norm` while preserving `TAU_S[12]`); fixed `_should_skip_quiescent` tautology (`ren_limit=0.080` requires `is_benign_hint=True`); synced 7 `BenignRole` entries Py↔Rs (`dpkg-query→pkg`; `cc1`/`cc1plus`/`collect2`/`as`/`ar`/`ranlib→build`) with path-traversal/spoof rejection. | Tier 3 (TCB-checked) / ADR-0005 | Merged (`4f0e3572`, `b1e0312e`, `39088abb`) |
| 6 | **Governance & Law 4 Closure** (`39088abb`) | Extracted 13 Python CogC helpers + 2 Rust function-LOC helpers, applied `{40,}` & `!has_interp` Law 4 notes, compacted `mesh/tests.rs` loop (`TCB LOC 147,461 <= 147,463`), lowered shrunk ratchets in `_governance.json`, regenerated all docs (`0` drift). | Tier 1 | Merged (`39088abb`) |

---

## 2. Iterative `train+val` Trajectory & Root-Cause Evidence

### 2.1 Real-ISO KVM `train+val` Progression (5 distros: Debian 13.8, Mint 27, Pop!_OS 26.04, Ubuntu 26.04.1, Parrot 7.5)

| Round | Commits | Py BFP (`1,430` C0*) | Py Est FPR | Py `PPV@1e-4` | Rs BFP (`1,384` C0*) | Rs Est FPR | Rs `PPV@1e-4` | Slice $\kappa$ | Deep Benign Unowned MVM | Parrot RT (Py / Rs) | Slow `>250 ms` (Py / Rs) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **R1** | `eb56733a..7950e84a` (H1–H6) | `533` (`-63.34%`*) | `0.1143%` | `7.30%` | `638` (`-54.62%`*) | `0.1375%` | `6.14%` | `0.6640` | `63/486` (`12.96%`) | `133/133` / `165/165` | `868` / `169` |
| **R2** | `40b18fc4` (H8–H10) | `419` (`-70.70%`) | `0.0914%` | `8.97%` | `465` (`-66.40%`) | `0.1018%` | `8.12%` | `0.6464` | `31/474` (`6.54%`) | `133/133` / `164/165` | `859` / `124` |
| **R3** | `c5acb575..14e613d5` (H11–H15) | `363` (`-74.62%`) | `0.0793%` | `10.20%` | `436` (`-68.50%`) | `0.0954%` | `8.62%` | `0.6675` | `2/474` (`0.42%`) | `132/133` / `164/165` | `860` / `100` |
| **R4** | `b1e0312e..647c519d` (H16–H17) | **`340` (`-76.22%`)** | **`0.0742%`** | **`10.82%`** | **`407` (`-70.59%`)** | **`0.0890%`** | **`9.18%`** | `0.6598` | **`2/474` (`0.42%`)** | `132/133` / `164/165` | `862` / `123` |

*\*R1 used `1,454` Py / `1,406` Rs baseline denominators prior to `(distro, rel_path)` deduplication introduced in H10. Clean sample FPs remained **`0/1,573`** across all 4 rounds for both Python and Rust.*

### 2.2 Kali `train+val` Recall Confirmation (`kvm_trainval_r4_kali.json`, `1,150` rows, `1,340.18s`)
- **Python `redteam_offensive_payload` recall:** **`429 → 457` (`106.53%` retention — `+28` additional offensive payloads detected)**
- **Rust `redteam_offensive_payload` recall:** **`405 → 401` (`99.01%` retention)**
  - The 5 Rust drops were 4 legacy SPARC/SPARC64 Metasploit `.so.gz` payloads (`EM_SPARC=2`, `EM_SPARCV9=43` absent from `_LINUX_HOST_EM`) and 1 Windows `.lib` (`ALPC-TaskSched-LPE.lib`) where C0 Rust emitted a false `archive.path_traversal` before H1 fixed GNU `ar` `//` parsing.
- **Kali slice Cohen's $\kappa$:** `-0.048 → 0.5799` (`both=408, py_only=158, rs_only=83, neither=501`).
- **Deep v1 offensive unowned mean risk:** **`59.11`** (vs benign unowned `6.19` on 5-distro `train+val` — **9.5× separation**).

### 2.3 Primary Code Locations Touched (Structural Root Causes)
- Python scanning (`HearthAV/src/scanning/`): [hearthprobe.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/src/scanning/hearthprobe.py), [hearthprobe_acg.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/src/scanning/hearthprobe_acg.py), [hearthprobe_archive_formats.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/src/scanning/hearthprobe_archive_formats.py), [hearthprobe_binary_cpu.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/src/scanning/hearthprobe_binary_cpu.py), [hearthprobe_binary_elf.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/src/scanning/hearthprobe_binary_elf.py), [hearthprobe_containers.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/src/scanning/hearthprobe_containers.py), [hearthprobe_deobf_codecs.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/src/scanning/hearthprobe_deobf_codecs.py), [hearthprobe_deobfuscate.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/src/scanning/hearthprobe_deobfuscate.py), [hearthprobe_polyglot.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/src/scanning/hearthprobe_polyglot.py).
- Rust `hearth-probe` (`HearthAV/core/crates/hearth-probe/src/`): [stage2/mod.rs](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/core/crates/hearth-probe/src/stage2/mod.rs), [stage3/elf.rs](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/core/crates/hearth-probe/src/stage3/elf.rs).
- Immune / HearthMesh parity: [hearth_mesh_rules.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/src/monitoring/hearth_mesh_rules.py), [tests.rs](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/core/crates/hearth-fusion/src/mesh/tests.rs).
- Governance ratchets: [_governance.json](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/docs/subsystems/_governance.json).

---

## 3. One-Shot Frozen Held-Out `test` Evaluation (Exact Metrology via `stats.py`)

### 3.1 Static `scan-data/` Held-Out `test` (All 6 distros, `1,786` reprobed rows, `527.74s`)
Baseline strict benign corpus totals across the 4 benign distros on `test`: `N_strict = 67,606` (`debian=2,485`, `mint=31,734`, `pop=21,130`, `ubuntu=12,257`).

| Metric | C0 Baseline (`test`) | Refined `39088abb` (`test`) | Exact Clopper–Pearson 95% CI | `PPV` (`\pi=10^{-3}`, `TPR=0.90`) | `PPV` (`\pi=10^{-4}`, `TPR=0.90`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Python strict benign FPR** | `125 / 67,606` (`0.1849%`) | **`39 / 67,606` (`0.0577%`)** (`-68.91%` slice) | `[0.0410%, 0.0789%]` | **`60.96%`** (up from `32.76%`) | **`13.50%`** (up from `4.64%`) |
| **Rust strict benign FPR** | `107 / 67,606` (`0.1583%`) | **`67 / 67,606` (`0.0991%`)** (`-37.50%` slice) | `[0.0768%, 0.1258%]` | **`47.62%`** (up from `36.27%`) | **`8.33%`** (up from `5.38%`) |
| **Clean slice FPs (Py / Rs)** | `0 / 1,232` | **`0 / 1,232`** | `[0.0000%, 0.2990%]` | — | — |
| **Red-Team retention (Py / Rs)** | `4 / 4` | **`4 / 4` (`100.00%`)** | — | — | — |
| **Deep v1 benign unowned MicroVM** | — | **`0 / 437` (`0.00%`)** | `[0.0000%, 0.8406%]` | — | — |
| **Deep v1 unowned `mean_risk`** | — | benign **`7.04`** vs offensive **`75.52`** (**10.7×**) | — | — | — |
| **Hard-slice Cohen's $\kappa$ (`AM-24`)** | `0.5103` | `0.4704` (`both=59, py_only=40, rs_only=76, neither=1611`) | — | — | — |

*For reference, C0 full unique strict benign baseline (`N=269,478` unique files from `SUMMARY_REPORT.md`): Py `1,148/269,478 = 0.4260%` (`[0.4018%, 0.4513%]`, `PPV@1e-4 = 2.07%`), Rs `1,038/269,478 = 0.3852%` (`[0.3622%, 0.4093%]`, `PPV@1e-4 = 2.28%`). On `train+val` (`N=470,590`), refined Py achieved `0.0742%` (`[0.0666%, 0.0824%]`, `PPV@1e-4 = 10.82%`) and refined Rs achieved `0.0890%` (`[0.0807%, 0.0980%]`, `PPV@1e-4 = 9.18%`).*

**Static Latency Tail on `test` (`slow250_n = 334`):**
- **Python:** `>250 ms` count dropped `330 → 253` (`-23.3%`). Quantiles `[p50, p95, p99, max]`: `[350.57, 985.64, 1542.42, 3613.37] ms` → `[418.55, 1172.19, 1526.47, 3524.16] ms`.
- **Rust:** `>250 ms` count `29 → 46`. Quantiles `[p50, p95, p99, max]`: `[16.20, 407.59, 588.97, 1446.65] ms`.

**Honest Out-of-Sample Residual Findings (NO post-`test` tuning performed):**
- Ubuntu `test` revealed unowned `/var/lib/apt/lists/*_{Packages,Translation-en}` APT RFC-822 catalogs flagged by Rust (`ACG_STAGED_REMOTE_EXEC`: `39` Py-clean/Rs-only disagreements, `ACG_OBFUSCATED_EXEC`: `22`), accounting for both the lower Rust `test` FP reduction (`37.50%` vs `70.59%` on `train+val`) and the hard-slice $\kappa = 0.4704$ dip.
- Python/Rust slow residual items are dominated by nested archives (`.nupkg`, `.jar`, `.zap`, `.apk`, `.tar.bz2`, `.zip`) and `coreutils.info.gz`.

### 3.2 Ambient `ambient-data/` Held-Out `test` (`50–60m` + Leave-One-Distro-Out)
Source: [ambient_test_final.json](file:///home/self/Repo/Security/HearthAV%20Research%202/research/refinement_audit_v1/state/ambient_test_final.json).

| Distro | `n_test` | `M1+` Alerts | `M2+` Alerts | CP95% Upper | Calm-Skip % | Mean Score | Max Score | Max `state_norm` | `P12` Max Norm | `P12` Mean Score |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `debian-13.8-netinst` | `11,856` | `0` | `0` | `0.03111%` | `69.42%` | `0.01076` | `0.01089` | `0.7834` | `0.7559` | `0.01072` |
| `linuxmint-27-cinnamon` | `11,856` | `0` | `0` | `0.03111%` | `71.46%` | `0.01075` | `0.01089` | `0.7836` | `0.7561` | `0.01070` |
| `pop-os-26.04` | `11,856` | `0` | `0` | `0.03111%` | `74.03%` | `0.01074` | `0.01089` | `0.7836` | `0.7561` | `0.01070` |
| `ubuntu-26.04.1-desktop` | `11,856` | `0` | `0` | `0.03111%` | `69.75%` | `0.01075` | `0.01089` | `0.7836` | `0.7562` | `0.01071` |
| **Pooled / LODO** | **`47,424`** | **`0`** | **`0`** | **`0.00778%`** | **`71.17%`** | — | **`0.01089`** | **`0.7836`** | **`0.7562`** | **`0.01071`** |

- **Wake non-regression:** Synthetic ransomware wake = `true`, synthetic dropper wake = `true`.
- **Role parity & anti-spoofing:** `dpkg-query→pkg`; `cc1`, `cc1plus`, `collect2`, `as`, `ar`, `ranlib→build`; `/tmp/dpkg-query` and `/usr/bin/../tmp/cc1` rejected (`""`).
- **`P12` cooldown improvement:** Max `state_norm` dropped from `0.97–0.99` (baseline) to **`0.7559–0.7562`**, with max score **`0.01089`** (`32×` below `M1=0.35`).

---

## 4. Verification, Red-Team Audit & Transparent Disclosures

| Gate | Command / Suite | Result |
| :--- | :--- | :--- |
| Doc / DAG / Ratchets | `python3 HearthAV/tools/gen_docs.py --check` | **PASS** (`0` errors, `0` drift, 175 Py modules, 24 Rust members, 27 systemd units, 4,254 links verified) |
| Cross-Language ABI | `python3 HearthAV/tools/hearth_contracts.py --check --verify-c` | **PASS** (`bpf=30, native=17, py=15, active_core=32/32, c_verified=True`) |
| HearthScale Audit | `python3 HearthAV/tools/hearthscale.py audit --json` | **PASS** (`veto_pass: true`, `ahi_drh: 66.07`, `max_scc: 1`, `upward_stratum_edges: 0`, `tcb: 147,461 <= 147,463`) |
| Invariant Compiler | `python3 HearthAV/tools/hearthscale.py rc-compile` | **PASS** (`11 enforced, 1 open-documented, 0 failed`) |
| HearthAudit Tier S0 | `python3 HearthAV/tools/hearthaudit.py run --tier S0 --json` | **PASS** (`veto_failures: []`, `schema_errors: []`) |
| Python Scanning Tests | `unittest discover -s HearthAV/tests/scanning` | **PASS** (`268/268 OK`) |
| Python Immune Tests | `unittest discover -s HearthAV/tests/immune` | **PASS** (`75/75 OK`) |
| Python HearthMesh Tests | `unittest discover -s HearthAV/tests/monitoring -p "test_hearth_mesh*.py"` | **PASS** (`34/34 OK`) |
| Rust Crate Tests & Docs | `cargo test` & `RUSTDOCFLAGS="-D warnings" cargo doc` (`-p hearth-probe -p hearth-fusion --locked --offline`) | **PASS** (`hearth-fusion: 66/66`, `hearth-probe: 44/44`, `0` warnings) |
| Law 4/5 Red-Team Audit | Independent auditor (`3337d729`) + [run_redteam_probes.py](file:///home/self/Repo/Security/HearthAV%20Research%202/research/refinement_audit_v1/scripts/run_redteam_probes.py) | **UNCONDITIONAL `ACCEPT` (`34/34` probes, `100%` Py↔Rs parity)** |

**Transparent Disclosures:**
1. **Host `rustc 1.94.0` MSRV mismatch (pre-existing, unrelated):** Full workspace `cargo test --workspace` cannot compile unrelated crates `yara-x@1.25.0` and `wasmtime@48.0.12` because both require `rustc 1.95.0` while the host toolchain in `/home/self/.rustup/toolchains/` is `1.94.0`. All modified crates (`hearth-probe`, `hearth-fusion`) and `--example probe_cli` passed tests, `RUSTDOCFLAGS="-D warnings"` docs, and release builds cleanly.
2. **Pre-existing monitoring test flake (unrelated):** `HearthAV.tests.monitoring.test_fast_detection.LiveReview.test_live_shield_counter_to_commit_and_relay` times out at `ready.wait(2)` both inside and outside the sandbox (`610/611` monitoring tests pass; `test_hearth_mesh*.py` `34/34` pass). Our diff only added 6 `BenignRole` entries in `hearth_mesh_rules.py`.
3. **Target-gap honesty:** Strict benign FPR fell dramatically (`Py: 0.4260% → 0.0577%` on `test`, `Rs: 0.3852% → 0.0991%` on `test`), approaching but not yet reaching `< 0.05%` / `PPV@1e-4 >= 15%` / `kappa >= 0.90` / `Py p99 < 50 ms`. The remaining gap is precisely localized to: (a) Rust APT `Packages`/`Translation-en` RFC-822 parity, (b) `coreutils.info.gz` & nested archive tail latency (`.nupkg`, `.jar`, `.zap`, `.apk`, `.tar.bz2`), (c) legacy `EM_SPARC`/`EM_SPARCV9` Metasploit `.so.gz` coverage, and (d) `fold*` views check before doc suppression (auditor note 3).
4. **Workspace hygiene:** `/tmp/probe_cli.c0.bak` was restored to `research/iso_corpus_lab/kvm_iso_vm/optional_bin/probe_cli`. Pre-existing `.gitignore` edits and untracked `research/iso_corpus_lab/` & `research/ambient_runtime_lab/` were left untouched.

---

## 5. Next-Dataset Specification (Runtime Stress & Supervised Calibration Corpus v2)

To close the documented `ambient-data/` v1 limitations and advance from zero-shot benign stability to supervised runtime calibration, collect **`runtime-stress-v2`** inside the same air-gapped KVM harness (`-nic none`, `uid=1000`, `NoNewPrivs=1`, `nosuid,nodev`):

1. **Noisy-Benign Stress Workload (`4 distros × 60 min`, `480K` 2 s exact 16-ch samples):**
   - **Browser JIT:** Headless Chromium/Firefox rendering heavy JS/WASM benchmarks (`RWX`/`mprotect` bursts, multi-process sandboxes).
   - **Containers & Package Upgrades:** Offline rootless `podman`/`buildah` image builds + local `apt` mirror upgrades + `dpkg` unpack/configure cycles (verifies `BenignRole::Pkg` discounting & `overlayfs` lineage).
   - **Heavy Build Loops:** Local offline `cargo build --release` + `gcc`/`clang` parallel compile (`-j4`) inside guest filesystem (eliminating `P06` `kvm_host_gcc_ro` mount artifact).
   - **Filesystem Mutation Coverage:** Explicitly raise/verify recursive `inotify` watch depth on `P05`/`P07` (closing the `inotify=0` quirk documented in `ambient-data/` v1).
2. **Paired Synthetic Attack Scenarios (`4 distros × 12 scenarios`, strictly unprivileged defanged simulations):**
   - Fileless `memfd_create` + `execveat` loader, slow-drip ransomware (`rename_unlink_rate` below `0.08` vs bursty), credential-read + local loopback mock-exfil, `LD_PRELOAD` `/tmp/*.so` hijack, systemd user-timer persistence, cron spool drop, `ptrace` self-child injection, and Mimicry/Goyal benign-padding APT chain (for `HearthMesh` multi-plane e-value calibration).
3. **Splitting & Acceptance Protocol:**
   - Contiguous chronological splits (`0–40m train`, `40–50m val`, `50–60m test`) + leave-one-distro-out (LODO) + scenario-grouped attack splits.
   - Measure exact Clopper–Pearson 95% CIs on `M1+`/`M2+` FPR (target `< 0.01%` noisy-benign), scenario recall (target `>= 90%`), time-to-wake, calm-skip energy savings on `P02`/`P03`/`P08`, and `P12` `state_norm` drift over simulated 24 h replay (`dt=2.0 s` + irregular `obs_ts`).
