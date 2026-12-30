# Empirical Refinement and Overfixing Analysis of Zero-Execution Multi-Engine Linux Endpoint Detection (HearthAV Audit v1)

**Artifact Date:** 2026-12-29  
**Code Baseline / Frozen SHA:** `main` → `research/refinement-audit-v1` (`39088abb`, 14 commits ahead of `main`; audit report state committed at `8175fca3`)  
**Benchmark Corpora:** `HearthAV-Research-Data` (`main`, HEAD `121b5a3`) — `scan-data/` v1 (`1,860,401` censused files; `1,515,403` unique `(sha256, ext)` rows; `290,638` provenance triplets) and `ambient-data/` v1 (`4 × 3,600 s`, `281,268` exact 16-channel samples, `3,067,623` zero-drop `tracefs` events)  
**Exclusion Constraint:** **Zero ClamAV** anywhere in code, fixtures, probes, or evaluation metrics.  
**Pre-Registration / ADR:** [ADR-0005](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/docs/adr/0005-static-fp-parity-latency-and-deep-calibration.md)

---

## Abstract

Real-world Linux antivirus deployment fails economically long before it fails on synthetic malware benchmarks: at realistic endpoint base rates ($\pi \in \{10^{-3}, 10^{-4}\}$), a `0.4%` benign false-positive rate (FPR) yields a positive predictive value (PPV) of only `2.07%–18.96%` (assuming `TPR = 0.90`). We conduct an iterative, hypothesis-driven refinement audit (`H1–H17`) of HearthAV's custom zero-execution static engines (Python `HearthProbe-Py v4`, Rust `hearth-probe`, `HearthProbe Deep v1`) and runtime components (`HearthImmune ML v2`, `HearthMesh`) using strict **TESSERACT** leakage controls: all root-cause clustering, rule synthesis, and Law 4/5 adversarial red-teaming occurred exclusively on `train+val` splits, followed by a **single frozen one-shot evaluation** on held-out `test` splits.

Across four KVM `train+val` rounds and one Kali offensive-recall confirmation run, structural root-cause fixes cut Python strict benign FPs by **`76.22%`** (`CP95 [73.93%, 78.41%]`; `est. FPR = 0.0742%`) and Rust strict benign FPs by **`70.59%`** (`CP95 [68.11%, 72.98%]`; `est. FPR = 0.0890%`), while raising Kali `redteam_offensive_payload` recall in Python (`429 → 457`, **`106.53%`**) and retaining **`99.01%`** in Rust (`405 → 401`). On the frozen held-out `test` split (`N_strict = 67,606` across 4 benign distros; `4/4` red-team files retained on both engines), Python generalized closely (`68.91%` reduction, `CP95 [59.77%, 77.07%]`, `est. FPR = 0.0577%`, `PPV@1e-4 = 13.50%`), `HearthProbe Deep v1` achieved **`0/437` (`0.00%`)** benign unowned MicroVM escalations with **`10.7×`** risk separation (`7.04` vs `75.52`), and `HearthImmune ML v2` recorded **`0/47,424`** alerts (`CP95 [0.00000%, 0.00778%]`) with `71.17%` calm-skip and `P12` cooldown `max_state_norm` reduced from `0.9948` to `0.7562`. However, Rust's held-out `test` FP reduction fell sharply to **`37.50%`** (`CP95 [28.20%, 47.53%]`, exact McNemar $p = 1.065 \times 10^{-3}$), exposing an APT RFC-822 / gzipped-doc parity gap and an unseen Qualcomm firmware variant. We present a formal three-tier **overfixing assessment**, concluding that overfixing is **low-to-moderate and localized**—absent in structural invariants and Deep/Immune calibration, present as diminishing-return complexity in vendor-specific firmware ABI matchers and stacked text-suppression heuristics.

---

## 1. Introduction & Threat Model

HearthAV defends Linux endpoints through three decoupled zero-execution / low-overhead planes:
1. **Static multi-stage deep probing:** Dual implementations in Python ([HearthAV/src/scanning/](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/src/scanning/)) and `#![forbid(unsafe_code)]` Rust ([HearthAV/core/crates/hearth-probe/](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/core/crates/hearth-probe/)) executing Stage 0 (containers/polyglots/carving), Stage 1 (normalization/XOR cryptanalysis), Stage 2 (Abstract Capability Graph, ACG), and Stage 3 (ELF/eBPF/bytecode analysis).
2. **Counterfactual provenance & dynamic triage (`HearthProbe Deep v1`):** Fuses static evidence with package-ownership provenance (`iso`, `cf_unowned`, `cf_tampered`) via Subjective Logic dissonance to decide whether to recommend MicroVM detonation.
3. **Runtime behavioral sentinel & fusion (`HearthImmune ML v2` / `HearthMesh`):** Tracks 16-channel 2 s telemetry with Delta-LIF calm-skipping, Bateman ODE cooldown decay, and verified `BenignRole` discounting across Python ([hearth_mesh_rules.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/src/monitoring/hearth_mesh_rules.py)) and Rust ([hearth-fusion](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/core/crates/hearth-fusion/)).

**Adversarial Threat Model (Law 4 / Law 5):** Every false-positive suppression rule creates a potential evasion surface. We assume an adaptive attacker who can:
- prepend valid-looking documentation, AppArmor, PPD, APT, changelog, or GNU Gettext `.mo` headers to executable scripts or droppers;
- embed `execve`/`memfd_create`/`ptrace` shellcode inside spoofed SYSLINUX COM32R, Qualcomm MBN, or UEFI PE overlays;
- truncate GNU `ar` archives or overflow `//` long-name tables past 64 KiB to conceal traversal or trailing payloads;
- abuse path traversal (`/usr/bin/../tmp/cc1`) or `/tmp/` binary naming to spoof trusted `BenignRole` identities;
- attempt to exploit calm-skip thresholds (`rename_unlink_rate`) during low-and-slow ransomware activity.

**Non-Negotiable Constraint:** Zero brittle distro package allowlists (e.g., no hardcoded exemptions for `linux-firmware`, `syslinux-common`, `manpages-dev`, or `libc6-dbg`). Every exemption must rest on verifiable structural format semantics plus active-attack negative gating.

---

## 2. Experimental Design & Statistical Metrology

### 2.1 Leakage-Controlled Split Protocol
- **Static (`scan-data/` v1):** `content_sha256`-grouped splits across 4 benign distros (`debian-13.8-netinst`, `linuxmint-27-cinnamon`, `pop-os-26.04`, `ubuntu-26.04.1-desktop`) and 2 red-team distros (`kali-2026.4-everything`, `parrot-security-7.5`). Re-probing ran inside an offline air-gapped Docker/KVM guest (`hearthav-iso-probe-kvm:v1`, `--network=none`). Because full re-probing of `1.5M` rows is prohibitive, each round re-probed targeted slices (all strict benign C0 FPs, stratified clean benign controls, offensive red-team positives, Deep v1 counterfactual items, and `>250 ms` tail items) and scaled corpus-wide FPR estimates strictly from exact C0 strict-benign denominators (`N_strict = 470,590` on 4-distro `train+val`; `N_strict = 67,606` on 4-distro `test`).
- **Runtime (`ambient-data/` v1):** Contiguous chronological splits (`0–40m train`, `40–50m val`, `50–60m test`) across all 4 benign distros (`47,424` held-out `test` samples = `11,856 × 4`), evaluated via leave-one-distro-out (LODO) consistency in [eval_ambient_test.py](file:///home/self/Repo/Security/HearthAV%20Research%202/research/refinement_audit_v1/scripts/eval_ambient_test.py).
- **One-Shot Evaluation Discipline:** No code edit occurred after inspecting `kvm_test_final.json` or `ambient_test_final.json`.

### 2.2 Exact Statistical Estimators
All intervals, PPV projections, agreement coefficients, and paired tests were computed using [HearthAV/tools/audit_lab/stats.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/tools/audit_lab/stats.py):
- **Clopper–Pearson 95% exact binomial CI:** via regularized incomplete beta $I_x(a, b)$ inversion.
- **Base-rate PPV (`AM-07`):** $\mathrm{PPV}(\pi) = \frac{\pi \cdot \mathrm{TPR}}{\pi \cdot \mathrm{TPR} + (1-\pi)\cdot \mathrm{FPR}}$ evaluated at $\pi \in \{10^{-3}, 10^{-4}\}$ with fixed reference $\mathrm{TPR} = 0.90$.
- **Inter-engine parity (`AM-24`):** Cohen's $\kappa$ plus exact two-sided McNemar $p$-value on discordant pairs (`py_only` vs `rs_only`).
- **Latency tail (`AM-23`):** Empirical order-statistic quantiles (`p50`, `p95`, `p99`, `max`) and `> 250 ms` counts on the targeted slow-file slice.
- **Governance & ratchet invariants:** Non-compensatory `gen_docs.py --check`, `hearth_contracts.py --check --verify-c`, `hearthscale.py audit` / `rc-compile`, `hearthaudit.py run --tier S0`, unit test suites, and independent Law 4/5 adversarial review.

---

## 3. Iterative Refinement Trajectory (`train+val` Only)

### 3.1 Hypothesis Groups (`H1–H17`)
- **Container & Archive Parsing (`H1`, `H16`):** Rust SVR4 GNU `ar` `//` long-name table parsing, 1 MiB cap with overflow `..` traversal check, and fail-open overlay prevention in Python on `archive:ar_record_truncated`.
- **ELF, Debug Info, Bootloaders & Firmware (`H2`, `H8`, `H13`, `H17`):** Skip `SHT_NOBITS` `.init_array`/`.fini_array` sections in detached GNU `.debug` ELFs; scope W^X/exec-stack checks to `_LINUX_HOST_EM`; verify SYSLINUX COM32R (`bios`, `efi32`, `efi64`, `!has_interp`, zero danger syscalls/cribs); verify Qualcomm MBN (`PT_NULL` `0x07000000`/`0x02200000`, `e_machine ∈ {40, 183, 164}`, `!has_interp`, 1 MiB crib check); skip `ET_REL`, non-host ISAs, `QCA-ATH*`, `CNIC bootoct` (BE MIPS), and UEFI PE body (`idx < pe_logical_end`) during embedded-ELF carving.
- **ACG, Manuals, `.mo` Catalogs & Declarative Guards (`H3`, `H4`, `H10`, `H12`, `H14`, `H16`, `H17`):** Structural GNU Gettext `.mo` magic (LE/BE + table bounds); compressed stream virtual-path preservation (`!gzip`/`!bz2`/`!xz`/`!zstd`); troff/Vim-help/Texinfo/split `.info-1..99`/Debian changelog/named project-doc suppression gated on `!has_decoded_stage1_layer` and `!has_active_attack_syntax`; call-syntax gating for `memfd_create`/`fexecve`/`execveat`/`ptrace`; AppArmor/PPD/APT RFC-822 guards; write-gated `cron_spool_write` and `_SYSTEMD_EXEC_SUSP_RE` Py↔Rs parity.
- **XOR Cryptanalysis & Latency Tail (`H5`, `H9`, `H15`, `H17`):** Hardened `klen<4` XOR cribs, `mbxor_8b` `src_print >= 0.85` & `(0x00, 0x20)` case-flip rejection, OpenSSH `is_legit_dynamic_runtime` `xor_cap=32768`, UTF-8 non-ZW/BiDi archive-member fast-skip (`.xpi`/`.ja`/pure binary assets), Fluent/CSS hyphenated-key encoding-mix fix (`{40,}` regex), Stage 4B skip on `.ftl`/`.properties`/`.css`/`.svg`/`.dtd`/`.po`, and Rust failed-compressed-stream skip (`.ko.xz`).
- **Deep v1 Provenance & Runtime (`H6`, `H7`, `H11`, `H16`):** `DEFAULT_BASE_RATE=0.05`; `is_opaque` MicroVM gating (`chameleon` or `file_nature ∈ {elf_bin, shared_lib, ml_artifact}`); suppress redundant `T4` tampered MicroVM; `.gem` (`ustar`) / `.mo` nature rules; optional `obs_ts` elapsed-time Bateman ODE decay in `LiquidImmuneSentinel.observe` (preserving `TAU_S[12]`); fixed `_should_skip_quiescent` tautology (`ren_limit=0.080` requires `is_benign_hint=True`); synced 7 `BenignRole` entries Py↔Rs (`dpkg-query→pkg`; `cc1`/`cc1plus`/`collect2`/`as`/`ar`/`ranlib→build`).

### 3.2 Real-ISO KVM `train+val` Progression (5 Distros)

```mermaid
xychart-beta
    title "Strict Benign Estimated FPR (%) Across Rounds vs Held-Out Test"
    x-axis ["C0 Unique", "R1 (H1-H6)", "R2 (H8-H10)", "R3 (H11-H15)", "R4 (H16-H17)", "Test (Frozen)"]
    y-axis "Estimated FPR (%)" 0 --> 0.45
    bar [0.4260, 0.1143, 0.0914, 0.0793, 0.0742, 0.0577]
    line [0.3852, 0.1375, 0.1018, 0.0954, 0.0890, 0.0991]
```
*(Bars = Python `HearthProbe-Py v4`; Line = Rust `hearth-probe`.)*

| Round | Commits | Py BFP (`1,430` C0*) | Py Cleared (CP95%) | Py Est FPR | Rs BFP (`1,384` C0*) | Rs Cleared (CP95%) | Rs Est FPR | Slice $\kappa$ | Deep Benign Unowned MVM | Parrot RT (Py / Rs) | Slow `>250 ms` (Py / Rs) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **R1** | `eb56733a..7950e84a` | `533` | `63.34%` | `0.1143%` | `638` | `54.62%` | `0.1375%` | `0.6640` | `63/486` (`12.96%`) | `133/133` / `165/165` | `868` / `169` |
| **R2** | `40b18fc4` | `419` | `70.70%` | `0.0914%` | `465` | `66.40%` | `0.1018%` | `0.6464` | `31/474` (`6.54%`) | `133/133` / `164/165` | `859` / `124` |
| **R3** | `c5acb575..14e613d5` | `363` | `74.62%` | `0.0793%` | `436` | `68.50%` | `0.0954%` | `0.6675` | `2/474` (`0.42%`) | `132/133` / `164/165` | `860` / `100` |
| **R4** | `b1e0312e..647c519d` | **`340`** | **`76.22%` `[73.93%, 78.41%]`** | **`0.0742%`** | **`407`** | **`70.59%` `[68.11%, 72.98%]`** | **`0.0890%`** | `0.6598` | **`2/474` (`0.42%`)** | `132/133` / `164/165` | `862` / `123` |

*\*R1 used `1,454` Py / `1,406` Rs baseline counts prior to `(distro, rel_path)` deduplication in H10. Clean-slice benign FPs stayed **`0/1,573`** (`CP95 [0.0000%, 0.2342%]`) across all rounds.*

### 3.3 Kali `train+val` Recall Confirmation & Law 4/5 Adversarial Hardening
- **Kali `train+val` (`1,150` rows, `1,340.18 s`, [kvm_trainval_r4_kali.json](file:///home/self/Repo/Security/HearthAV%20Research%202/research/refinement_audit_v1/state/kvm_trainval_r4_kali.json)):**
  - Python `redteam_offensive_payload`: **`429 → 457` (`106.53%`, `+28` true positives gained)**.
  - Rust `redteam_offensive_payload`: **`405 → 401` (`99.01%`)** — drops were 4 legacy SPARC/SPARC64 Metasploit `.so.gz` payloads (`EM_SPARC=2`, `EM_SPARCV9=43` absent from `_LINUX_HOST_EM`) plus 1 C0 false `archive.path_traversal` on Windows `.lib` (`ALPC-TaskSched-LPE.lib`).
  - Slice Cohen's $\kappa$: `-0.0480 → 0.5799` (`both=408, py_only=158, rs_only=83, neither=501`, exact McNemar $p = 1.556 \times 10^{-6}$).
  - Deep v1 offensive unowned `mean_risk`: **`59.11`** (vs `6.19` benign on 5-distro `train+val`, **9.5× separation**).
- **Independent Law 4/5 Red-Team Audit (`3337d729`):** Initial review of `H1–H15` returned `REVISE` with **0 hardcoded package allowlists** and **14 real security/parity findings (`F1–F14`)**, notably Rust `slice_ia32_syscalls` returning mapped x86-64 IDs inside COM32R verification (`AS02`), Python returning early on truncated `ar` archives (`AS13`), fake declarative headers hiding active commands (`F1–F2`), and an immune calm-gate tautology (`F5`). Commit `b1e0312e` (`H16`) closed all 14 findings; re-audit returned **UNCONDITIONAL `ACCEPT`** with **`34/34` probes passing** (`20/20` anti-spoofing `AS*` + `12/12` unseen generalization `GN*` + `2/2` extra probes, `100%` Py↔Rs parity; [redteam_probes_result.json](file:///home/self/Repo/Security/HearthAV%20Research%202/research/refinement_audit_v1/state/redteam_probes_result.json)).

---

## 4. Frozen One-Shot Held-Out `test` Results (`39088abb`)

### 4.1 Static `scan-data/` Held-Out `test` (All 6 Distros, `1,786` rows, `527.74 s`)
Source: [kvm_test_final.json](file:///home/self/Repo/Security/HearthAV%20Research%202/research/refinement_audit_v1/state/kvm_test_final.json). Corpus denominator across 4 benign distros: `N_strict = 67,606` (`debian=2,485`, `mint=31,734`, `pop=21,130`, `ubuntu=12,257`).

| Metric | C0 Baseline (`test`) | Refined `39088abb` (`test`) | Exact Clopper–Pearson 95% CI | `PPV` ($\pi=10^{-3}$) | `PPV` ($\pi=10^{-4}$) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Python strict benign FPR** | `125/67,606` (`0.1849%`) | **`39/67,606` (`0.0577%`)** | `[0.0410%, 0.0789%]` | **`60.96%`** (from `32.76%`) | **`13.50%`** (from `4.64%`) |
| **Python slice FP reduction** | `119` FPs | **`37` FPs (`68.91%` cleared)** | `[59.77%, 77.07%]` | — | — |
| **Rust strict benign FPR** | `107/67,606` (`0.1583%`) | **`67/67,606` (`0.0991%`)** | `[0.0768%, 0.1258%]` | **`47.62%`** (from `36.27%`) | **`8.33%`** (from `5.38%`) |
| **Rust slice FP reduction** | `104` FPs | **`65` FPs (`37.50%` cleared)** | `[28.20%, 47.53%]` | — | — |
| **Clean-slice FPs (Py / Rs)** | `0/1,232` | **`0/1,232`** | `[0.0000%, 0.2990%]` | — | — |
| **Red-Team retention (Py / Rs)** | `4/4` | **`4/4` (`100.00%`)** | — | — | — |
| **Deep v1 benign unowned MVM** | — | **`0/437` (`0.00%`)** | `[0.0000%, 0.8406%]` | — | — |
| **Deep v1 unowned `mean_risk`** | — | benign **`7.04`** vs off **`75.52`** (**10.7×**) | — | — | — |
| **Hard-slice Cohen's $\kappa$** | `0.5103` | **`0.4704`** (`both=59, py_only=40, rs_only=76, neither=1611`) | McNemar $p = 1.065 \times 10^{-3}$ | — | — |

**Latency Tail (`slow250_n = 334`):**
- Python `>250 ms`: `330 → 253` (`-23.3%`); `[p50, p95, p99, max]`: `[350.57, 985.64, 1542.42, 3613.37] ms` → `[418.55, 1172.19, 1526.47, 3524.16] ms`.
- Rust `>250 ms`: `29 → 46`; `[p50, p95, p99, max]`: `[16.20, 407.59, 588.97, 1446.65] ms` (dominated by `.apk`, `.jar`, `.zap`, `.nupkg`, `coreutils.info.gz`).

*C0 full unique corpus baseline (`N = 269,478` from `SUMMARY_REPORT.md`): Py `1,148/269,478 = 0.4260%` (`[0.4018%, 0.4513%]`, `PPV@1e-4 = 2.07%`), Rs `1,038/269,478 = 0.3852%` (`[0.3622%, 0.4093%]`, `PPV@1e-4 = 2.28%`).*

### 4.2 Ambient `ambient-data/` Held-Out `test` (`50–60m` + LODO)
Source: [ambient_test_final.json](file:///home/self/Repo/Security/HearthAV%20Research%202/research/refinement_audit_v1/state/ambient_test_final.json).
- **Pooled alerts:** **`0/47,424`** `M1+` and `M2+` (`CP95 [0.00000%, 0.00778%]`), LODO **`0/11,856`** across every distro (`CP95 [0.00000%, 0.03111%]` each).
- **Calm-skip:** **`71.17%`** pooled (`debian 69.42%`, `mint 71.46%`, `pop 74.03%`, `ubuntu 69.75%`).
- **Cooldown stability:** `P12` `max_state_norm` = **`0.7559–0.7562`** (down from baseline `0.97–0.99`); maximum score across all `47,424` samples = **`0.01089`** (`32×` below `M1=0.35`).
- **Non-regression:** Synthetic ransomware wake = `true`, synthetic dropper wake = `true`, all 7 `BenignRole` entries matched Py↔Rs with `/tmp/dpkg-query` and `/usr/bin/../tmp/cc1` rejected.

### 4.3 Governance & Engineering Gates
- `gen_docs.py --check`: **PASS** (`0` errors, `0` drift, `175` Py modules, `24` Rust members, `27` systemd units, `4,254` links).
- `hearth_contracts.py --check --verify-c`: **PASS** (`active_core=32/32`, `c_verified=True`).
- `hearthscale.py audit`: **PASS** (`veto_pass: true`, `ahi_drh: 66.07`, `max_scc: 1`, `upward_stratum_edges: 0`, `tcb: 147,461 <= 147,463`).
- `hearthscale.py rc-compile`: **PASS** (`11 enforced, 1 open-documented, 0 failed`).
- `hearthaudit.py run --tier S0`: **PASS** (`veto_failures: []`, `schema_errors: []`).
- Unit tests: `scanning` **`268/268`**, `immune` **`75/75`**, `test_hearth_mesh*.py` **`34/34`**, `hearth-fusion` **`66/66`**, `hearth-probe` **`44/44`**, `RUSTDOCFLAGS="-D warnings" cargo doc` **0 warnings**.
- **Pre-existing unrelated disclosures:** Host `rustc 1.94.0` cannot compile unrelated workspace crates `yara-x@1.25.0`/`wasmtime@48.0.12` (require `1.95.0`); `test_live_shield_counter_to_commit_and_relay` flakes on `ready.wait(2)` (`610/611` monitoring tests pass).

---

## 5. Dedicated Assessment of Overfixing and Overfitting

**Question:** Did `H1–H17` merely fit `train+val` quirks, or did they fix true structural root causes?

We evaluate this quantitatively using four independent diagnostics: (1) **train+val → held-out `test` reduction gap** (with exact Clopper–Pearson CIs), (2) **out-of-distribution offensive recall** (Kali `train+val`), (3) **adversarial bypass / maintenance burden** (Law 4 `F1–F14` + CogC/LOC ratchets), and (4) **held-out `test` residual error taxonomy**.

```mermaid
flowchart LR
    A["17 Hypotheses (H1-H17)<br/>0 package allowlists"] --> B["Tier A: True Structural Invariants<br/>(Strong generalization, low complexity)"]
    A --> C["Tier B: Dual-Impl Parity Lag<br/>(Under-generalization in Rust only)"]
    A --> D["Tier C: Localized Overfixing Signals<br/>(Vendor ABI & heuristic stacking)"]
    B --> B1["SHT_NOBITS, ar //, obs_ts,<br/>Deep base_rate, call-syntax,<br/>Py test 68.91% overlaps 76.22%"]
    C --> C1["Rs test 37.50% vs 70.59%<br/>McNemar p=1.07e-3<br/>APT Packages / coreutils.gz"]
    D --> D1["Unseen ath12k m3.bin.zst,<br/>4 SPARC drops, 14 Law-4 bypasses,<br/>13 Py CogC + 2 Rs LOC breaches"]
```

### 5.1 Quantitative Generalization Gap Test

| Engine / Component | `train+val` Performance (CP95%) | Held-Out `test` Performance (CP95%) | Gap & Interpretation |
| :--- | :---: | :---: | :--- |
| **Python FP reduction** | `76.22%` `[73.93%, 78.41%]` | `68.91%` `[59.77%, 77.07%]` | **`-7.31 pp` (CIs overlap!)** — No meaningful overfitting; generalizes out-of-sample. |
| **Rust FP reduction** | `70.59%` `[68.11%, 72.98%]` | **`37.50%` `[28.20%, 47.53%]`** | **`-33.09 pp` (non-overlapping!)** — Severe **asymmetric parity lag** (not memorization): unseen Ubuntu `test` docs/APT catalogs hit Rust-only gaps. |
| **Deep v1 benign unowned MVM** | `0.42%` (`2/474`) `[0.05%, 1.52%]` | **`0.00%` (`0/437`) `[0.00%, 0.84%]`** | **Improved on `test`** — Zero overfitting; `10.7×` risk separation holds. |
| **Ambient `HearthImmune ML v2`** | `0/233,844` alerts; `P12` `0.7885` | **`0/47,424` alerts; `P12` `0.7562`** | **Identical across all 4 LODO distros** — Zero overfitting. |
| **Inter-engine parity (hard slice)** | $\kappa = 0.6598$ (McNemar $p = 9.88 \times 10^{-12}$) | $\kappa = 0.4704$ (McNemar $p = 1.07 \times 10^{-3}$) | Statistically significant **systematic Rust bias** (`rs_only > py_only` on both benign splits). |

### 5.2 Three-Tier Overfixing Classification

1. **Tier A — True Structural Invariants (NO Overfixing; Keep Permanently):**
   - `SHT_NOBITS` skipping in detached `.debug` ELFs (`H2`)
   - GNU `ar` `//` string-table parsing + 1 MiB overflow traversal check + non-early truncation handling (`H1`, `H16`)
   - Compressed virtual-path preservation (`!gzip`/`!bz2`/`!xz`/`!zstd`) and validated GNU Gettext `.mo` bounds (`H3`, `H16`)
   - Call-syntax gating (`memfd_create`/`fexecve`/`execveat`/`ptrace`) & write-verb persistence gating (`H4`, `H14`)
   - `HearthProbe Deep v1` `DEFAULT_BASE_RATE=0.05` & `is_opaque` MicroVM gating (`H6`, `H11`)
   - `LiquidImmuneSentinel` real elapsed `obs_ts` Bateman ODE decay (`H7`) & `BenignRole` parity (`H7`, `H16`)
   - *Evidence:* Overlapping Python CIs, `0/1,232` clean-slice FPs, `106.53%` Kali Python recall, `0/437` Deep MVM on `test`, `0/47,424` Ambient alerts, `12/12` unseen `GN*` probes passing.

2. **Tier B — Asymmetric Dual-Impl Parity Lag (Under-Generalization, NOT Overfitting):**
   - Rust's `33.09 pp` drop on `test` stems directly from missing Python's declarative RFC-822 APT `Packages`/`Translation-en` handling and specific gzipped documentation paths (`coreutils/{NEWS,changelog,info}.gz`, `libgnutls*/NEWS.gz`), NOT from memorizing `train+val` files (in fact, `rs_only` dominated disagreements on *both* R4 `train+val` and `test`).
   - *Fix:* Single-source the declarative/doc rule table (or generate Rust tables from shared JSON spec) rather than hand-porting rules independently.

3. **Tier C — Genuine Overfixing / Whack-a-Mole Signals (Stop Stacking Here!):**
   - **Per-vendor firmware ABI matchers (`QCA-ATH*`, `CNIC bootoct`, `Qcom MBN`, `COM32R`):** Although structurally verified and zero-allowlist, held-out `test` *immediately* surfaced an unseen Qualcomm firmware variant: **`/usr/lib/firmware/ath12k/WCN7850/hw2.0/m3.bin.zst`** (`elf.rwx_segment_wx_violation`). Enumerating vendor firmware ABIs one ISO at a time is textbook reactive overfixing that does not scale across hardware generations.
   - **ISA-list narrowing (`_LINUX_HOST_EM`):** Restricting W^X checks to 10 modern Linux ISAs caused the **4 legacy SPARC/SPARC64 Metasploit `.so.gz` drops** on Kali (`EM_SPARC=2`, `EM_SPARCV9=43`). Better: evaluate W^X on *all* `EM_*` targets when unowned/anomalous, and discount *only* verified package-signed firmware/bootloaders via Deep v1 provenance.
   - **Rule-stacking complexity & Law 4 churn:** Accumulating 13+ text-vs-code suppression heuristics pushed **13 Python functions past legacy CogC caps and 2 Rust functions past 300/1,266 LOC caps** (requiring refactoring in `39088abb`), and **introduced 14 adversarial bypasses (`F1–F14`)** during `H1–H15` before `H16` closed them. High bypass-discovery-per-fix ratio is the classic empirical signature of overfixing via ad-hoc heuristic layering.
   - **Tail-latency micro-optimizations:** Fast-skip tweaks trimmed Python `>250 ms` by `23.3%` on `test` (`330 → 253`), yet Rust `>250 ms` rose (`29 → 46`) on `.apk`/`.jar`/`.info.gz`. Further regex micro-tuning will yield diminishing returns compared to structural decompression/view-budget ceilings.

### 5.3 Overall Overfixing Verdict
> **Verdict: Low-to-moderate, strictly localized overfixing — NOT broad overfitting.**
> - **Zero classical overfitting:** No package allowlists; Python `test` reduction (`68.91%`) statistically overlaps `train+val` (`76.22%`); Deep v1 (`0.00%` MVM), Ambient ML v2 (`0/47,424`), and Kali OOD recall (`106.53%` Py / `99.01%` Rs) all held or improved.
> - **Clear stopping rule reached:** We have hit the point of diminishing returns for *more* micro-heuristics in Stages 1–3. Continuing to add vendor firmware signatures or prose edge-cases will degrade maintainability and grow the adversarial spoofing surface faster than it improves `PPV@1e-4`.

**Recommended Strategic Pivot for `v2`:**
1. **Replace vendor ABI chasing with provenance-weighted triage:** Keep ELF W^X broad (restore `EM_SPARC`/`EM_SPARCV9`), let `HearthProbe Deep v1` down-rank *verified package-owned* firmware, and reserve vendor matchers only for unowned zero-trust binaries.
2. **Eliminate manual Regime-3 rule drift:** Compile declarative/doc/APT RFC-822 classifiers from a single canonical specification under `HearthAV/contracts/` so Python and Rust cannot silently diverge (`kappa` target `>= 0.90`).
3. **Close residual `test` items cleanly in one bounded `v2` cycle:** (a) APT `Packages`/`Translation-en` + `coreutils.info.gz` Rust parity, (b) `fold*` normalized view check before doc suppression (auditor note 3), (c) `xfs_scrub@.service` / `lwp-request` / `busybox.1.gz` root-cause review, and (d) structural decompression budgets for `.nupkg`/`.jar`/`.zap`/`.apk`.

---

## 6. Threats to Validity & Next-Dataset Specification (`runtime-stress-v2`)

### 6.1 Threats to Validity
- **Small held-out `test` red-team denominator (`n = 4`):** `content_sha256`-grouped splits placed almost all Metasploit/offensive positives in `train+val` (`500` Kali + `179` Parrot reprobed). Consequently, Kali `train+val` (`429→457` Py, `405→401` Rs) provides much higher statistical power on recall than `test` (`4/4`).
- **Slice-scaled FPR estimates:** Corpus-wide FPRs scale C0 strict-benign totals by the measured slice clearance ratio, validated against stratified clean controls (`0/1,573` `train+val`, `0/1,232` `test`; upper CP95 `0.23%–0.30%`). A full `1.5M`-row re-scan would remove extrapolation uncertainty.
- **Unobserved `ambient-data/` v1 regimes:** Headless non-JIT execution, `P06` `kvm_host_gcc_ro` read-only host mount, and `P05`/`P07` `inotify=0` watch-depth quirk prevent generalizing `0/47,424` to heavy desktop/container workloads.

### 6.2 Next-Dataset Specification (`runtime-stress-v2`)
To calibrate runtime engines with supervised signal inside the same air-gapped KVM harness (`-nic none`, `uid=1000`, `NoNewPrivs=1`, `nosuid,nodev`):
- **Noisy-benign stress (`4 distros × 60 min`, ~`480K` 2 s exact 16-ch samples):** Headless Chromium/Firefox JS+WASM JIT (`RWX`/`mprotect` bursts); offline rootless `podman`/`buildah` builds + local `apt`/`dpkg` upgrades; guest-native offline `cargo build --release` + `gcc -j4` (eliminating `P06` `kvm_host_gcc_ro`); verified recursive `inotify` watches on `P05`/`P07`.
- **Paired synthetic attacks (`4 distros × 12 scenarios`, strictly defanged/unprivileged):** Fileless `memfd_create`+`execveat`, slow-drip ransomware (`rename_unlink_rate < 0.08` vs bursty), credential-read + loopback mock-exfil, `LD_PRELOAD` `/tmp/*.so` hijack, systemd user-timer persistence, cron spool drop, `ptrace` self-child injection, and Goyal mimicry benign-padding APT chains.
- **Protocol & acceptance:** Chronological `0–40m / 40–50m / 50–60m` + LODO + scenario-grouped attack splits; exact CP95 noisy-benign `M1+`/`M2+` FPR `< 0.01%`, attack recall `>= 90%`, and simulated 24 h `P12` `state_norm` drift stability.

---

## Reproducibility & Key Artifacts
- **Frozen commit / final report:** `39088abb` / `8175fca3` on `research/refinement-audit-v1`
- **Audit state JSONs:** [kvm_trainval_r4.json](file:///home/self/Repo/Security/HearthAV%20Research%202/research/refinement_audit_v1/state/kvm_trainval_r4.json) · [kvm_trainval_r4_kali.json](file:///home/self/Repo/Security/HearthAV%20Research%202/research/refinement_audit_v1/state/kvm_trainval_r4_kali.json) · [kvm_test_final.json](file:///home/self/Repo/Security/HearthAV%20Research%202/research/refinement_audit_v1/state/kvm_test_final.json) · [ambient_test_final.json](file:///home/self/Repo/Security/HearthAV%20Research%202/research/refinement_audit_v1/state/ambient_test_final.json) · [redteam_probes_result.json](file:///home/self/Repo/Security/HearthAV%20Research%202/research/refinement_audit_v1/state/redteam_probes_result.json)
- **Prior summary report:** [FINAL_REPORT.md](file:///home/self/Repo/Security/HearthAV%20Research%202/research/refinement_audit_v1/FINAL_REPORT.md) · [LAB_NOTEBOOK.md](file:///home/self/Repo/Security/HearthAV%20Research%202/research/refinement_audit_v1/LAB_NOTEBOOK.md)
- **Metrology engine:** [stats.py](file:///home/self/Repo/Security/HearthAV%20Research%202/HearthAV/tools/audit_lab/stats.py) · **Red-team probe runner:** [run_redteam_probes.py](file:///home/self/Repo/Security/HearthAV%20Research%202/research/refinement_audit_v1/scripts/run_redteam_probes.py)
