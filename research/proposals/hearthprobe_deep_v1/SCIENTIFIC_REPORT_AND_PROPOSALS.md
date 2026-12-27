# Scientific Research Report & Proposal Paper: `HearthProbe Deep v1`

**Program:** Pre-Session 12 Scientific Feasibility Study (`research/proposals/hearthprobe_deep_v1/`)  
**Date:** December 27, 2026  
**Environment:** Pop!_OS 22.04 LTS (`jammy`), Linux `7.2.15-76070215-generic` x86_64, 11th Gen Intel Core i5-11600K (12 logical CPUs), `ext4` root volume, Python `3.10.12`, live read-only HearthAV modules (`hearthprobe`, `hearthprobe_explain`, `hearthprobe_binary_cpu`, `hearthprobe_ml`, `hearthshell_python_ast`, `hearthshell_actionable`, `scanner`)  
**Scope:** Pure scientific research, capability auditing, literature synthesis (38 citations), and 6 reproducible experiments using 100% benign synthetic fixtures (RFC 2606 `*.example`, RFC 5737 TEST-NET IPs) and read-only host inspection. **Zero production files under `HearthAV/` were modified. Zero malware executed. Zero EICAR written to disk.**

---

## 1. Abstract & Ethical Mandate

HearthProbe (`42,509` LOC across Python and zero-unsafe Rust) is already a strong multi-stage static threat scanner — achieving `100.00%` across Session 3's 603-case benchmark. Yet our empirical audit exposes a critical operational gap: **HearthProbe is engineered as a fast, bounded, standalone scalar scanner**, not as an **on-request or mesh-escalated deep file investigator**. On files larger than `32 MiB` (Python) or `64 MiB` (Rust worker), on Mantovani-style low-entropy packed payloads, on unseen repeating-key XOR ciphers, on AI/ML model artifacts (`pickle`, `GGUF`), on header-stripped Chameleon masquerades, and on real OS binaries lacking provenance context, standalone HearthProbe leaves measurable blind spots (`2/9 = 22.22%` recall on our deep-evasion suite, `0/3` past `32 MiB`, `4/60 = 6.67%` uncontextualized T3/T4 OS-binary alarms, and `10/10` silent `T0/0.0` collapses on capped reads).

Crucially, **HearthAV already owns `39,907` LOC of specialized engines (`0.939×` the size of HearthProbe itself)** sitting right next to it: `HearthProc` (`proc_inspect*`), `HearthMem` (`mem_inspector*`), `HearthMesh` (`hearth_mesh*` + `hearth-fusion::mesh`), `HearthShell` (`python_ast`, `powershell`, `pdg`, `dsl`, `binary_explain`, `detonate`, `nlg`, `actionable`), `HearthProvenance`, `HearthKernelForensics`, and `HearthImmune`.

This paper proposes **`HearthProbe Deep v1`** — a **new second probe tier** invoked strictly **on explicit user request** or when **`HearthMesh`'s Value-of-Information (VoI) governor (`CueKind::DeepProbe`)** determines the expected uncertainty reduction outweighs its battery cost. Across **six reproducible experiments**, we validate the mathematics, architecture, cross-engine fusion, uncertainty calculus, and plain-English UX needed to inspect files of **any size** efficiently, determine their **true nature and risks with high calibrated confidence**, and explain findings in **simple plain English with multi-axis scores** — while honestly reporting every rejected hypothesis and theoretical limit (HearthAV Laws 1–7).

---

## 2. Two-Speed Architecture: `HearthProbe Fast` vs. `HearthProbe Deep`

Keeping real-time protection battery-optimal (`0.0 J/hr` idle) forbids running heavy analysis on every ordinary file. Instead, we introduce a **strict two-speed inspection architecture**:

- **`HearthProbe Fast` (Existing):** Sub-10 ms bounded triage (`SAMPLE = 512 KiB`, `MAX_READ_BYTES = 32 MiB` Py / `64 MiB` Rust) outputting fast `T0–T4` signals. Unchanged for routine hot paths.
- **`HearthProbe Deep` (Proposed New Probe Type):** Triggered ONLY by (a) explicit user request (`hearthav deep-probe <path>`, Process Inspector row click, desktop review drawer) or (b) `HearthMesh` emitting `CueKind::DeepProbe` when fast uncertainty $u$ or multi-plane risk warrants escalation.

```mermaid
flowchart TD
    User["User Request (CLI / GTK / Process Inspector)"] --> Gate["DeepProbe Orchestrator (Zero-Exec · Pinned fd)"]
    Mesh["HearthMesh VoI Governor (CueKind::DeepProbe)"] --> Gate
    Gate --> Stream["P1: Size-Invariant Streamer (pread + POSIX_FADV_DONTNEED)<br/>Streaming Aho-Corasick + Exact O(n) PELT Segmentation"]
    Stream --> Info["P2: Info-Theory & Spectral Engine<br/>(Renyi H0..H_inf, Bigram MI, NCD, Sub-Stream, Friedman IoC XOR)"]
    Stream --> Nature["P3: File Nature & LangSec Engine<br/>(Grammar + JS-Div Fallback + Pickle/Safetensors/GGUF)"]
    Stream --> Spec["P4: Cross-Engine Specialists<br/>(HearthShell AST/PS/PDG/SBOM + HearthKernelForensics)"]
    Gate --> Proc["P4: HearthProc & HearthMem Bridge<br/>(dpkg/FDO Provenance + Live PID/FD/RAM Check)"]
    Info --> Fuse["P5: Subjective Logic (b,d,u,a) + Monotone Risk<br/>+ Coverage Vacuity + Dissonance + Vovk-Wang e_deep"]
    Nature --> Fuse
    Spec --> Fuse
    Proc --> Fuse
    Fuse --> OptVM["Optional Opt-In KVM MicroVM (hearthshell_detonate)<br/>ONLY if High-u Opaque Binary + Explicit Consent"]
    OptVM --> Fuse
    Fuse --> NLG["P7: Deterministic Plain-English Realizer<br/>(Zoom-0/1/2 · 6 Questions · Multi-Axis Scores · Anti-Spoof)"]
    Fuse -. "Anti-Echo Plane::Static e_deep" .-> Mesh
```

---

## 3. Mathematical & Scientific Framework

### 3.1 Higher-Order Information Theory & Low-Entropy Packing (`P2`)
Zero-order Shannon entropy ($H_1$) alone is trivially defeated by byte-stuffing and reduced-alphabet encodings (Mantovani et al., NDSS 2020). `HearthProbe Deep` computes a compact **multi-order statistical signature** over every carved/flagged block:
- **Rényi Entropy Spectrum (Rényi, 1961):**
  $$H_0 = \log_2 |\mathcal{S}|, \qquad H_1 = -\sum_i p_i \log_2 p_i, \qquad H_2 = -\log_2 \sum_i p_i^2, \qquad H_\infty = -\log_2 \max_i p_i, \qquad \Delta H = H_1 - H_\infty$$
- **Miller-Madow Corrected Conditional Entropy & Mutual Information (Miller, 1955):**
  $$\hat{I}_{\text{MM}}(X_t; X_{t-1}) = H_1(X) - H(X_t \mid X_{t-1}) - \frac{|\mathcal{S}_{\text{bi}}| - 1}{2N \ln 2}$$
- **Normalized Compression Distance (Cilibrasi & Vitányi, 2005):**
  $$\text{NCD}(x, r) = \frac{C(xr) - \min(C(x), C(r))}{\max(C(x), C(r))}$$
- **Sub-Stream Packing & Blind Repeating-Key XOR Periodicity (Friedman, 1922):**
  Compute even/odd stride entropies $(H_{\text{even}}, H_{\text{odd}})$, non-zero filtered entropy $H_{\text{nz}}$, and lag-$k$ byte coincidence rate:
  $$IC(k) = \frac{1}{L - k} \sum_{i=0}^{L-k-1} \mathbb{I}[x_i = x_{i+k}], \qquad R_{\text{IC}} = \frac{\max_{k \in [2,64]} IC(k)}{\text{median}_k\, IC(k)}$$
  followed by per-column ASCII/code frequency recovery with **zero crib tables**.

### 3.2 Size-Invariant Streaming & Exact $O(n)$ PELT Segmentation (`P1`)
For a file of arbitrary length $B$, divide into $n = \lceil B / w \rceil$ fixed blocks read via `os.pread()` (evicting clean pages via `fsync` + `POSIX_FADV_DONTNEED`). Each block yields feature vector $\mathbf{y}_i \in \mathbb{R}^d$, while a boundary-safe streaming Aho-Corasick automaton scans raw bytes continuously across chunk overlaps. **PELT** (Killick, Fearnhead & Eckley, JASA 2012) minimizes the exact penalized segmentation cost using $O(1)$ prefix sums:
$$F(t) = \min_{s \in \mathcal{R}_t} \left[ F(s) + \mathcal{C}(\mathbf{y}_{s+1:t}) + \beta \right], \qquad \text{prune } s \text{ when } F(s) + \mathcal{C}(\mathbf{y}_{s+1:t}) + K \ge F(t)$$
with $K = 0$ for the exact multivariate L2 SSE cost. **Only** anomalous interior segments (plus bounded head/tail anchors) are carved into deep Stage 0–4 parsers — keeping heap memory **$O(1)$ in file size**.

When scanning multi-GiB opaque files under a hard time budget (sampling $k$ blocks of size $w$ out of $N = B/w$), `HearthProbe Deep` **must** report exact finite-population **hypergeometric coverage bounds** (Cochran, 1977) for a target payload of $M$ blocks:
$$P(\text{hit} \ge 1) = 1 - \prod_{i=0}^{k-1} \frac{N - M - i}{N - i}$$
and fold the uninspected fraction directly into epistemic uncertainty $u$ — **never** returning "clean".

### 3.3 Statistical File-Nature Fallback (Chameleon Defense, `P3`)
When strict grammar/magic validation fails or mismatches the extension, `HearthProbe Deep` classifies the content distribution $P$ against reference centroids $Q_c$ via symmetric, bounded **Jensen-Shannon Divergence** (Lin, 1991):
$$D_{\text{JS}}(P \| Q_c) = \frac{1}{2} D_{\text{KL}}(P \| M) + \frac{1}{2} D_{\text{KL}}(Q_c \| M), \qquad M = \frac{1}{2}(P + Q_c)$$

### 3.4 Subjective Logic, Monotone Risk & Anytime-Valid $e_{\text{deep}}$ (`P5`)
Replacing a single scalar score, `HearthProbe Deep` outputs a **Subjective Opinion** $\omega = (b, d, u, a)$ (Jøsang, 2016; Jøsang, Cho & Chen, 2018) with $b + d + u = 1$:
$$u_{\text{cov}} = 1 - c_{\text{parsed}} \cdot s_{\text{clarity}}, \qquad b = (1 - u_{\text{cov}})\frac{w_{\text{mal}}}{w_{\text{mal}} + w_{\text{ben}} + 2}, \qquad d = (1 - u_{\text{cov}})\frac{w_{\text{ben}}}{w_{\text{mal}} + w_{\text{ben}} + 2}$$
$$u = 1 - b - d, \qquad \text{Diss}(\omega) = \frac{2 \min(b, d)}{b + d + \epsilon}, \qquad P(\text{mal}) = b + a \cdot u$$
- **Monotonicity (Incer et al., 2018):** Junk padding, prose stuffing, or benign imports **cannot decrease** $w_{\text{mal}}$ or $b$.
- **Vacuity ($u$):** Unread bytes past a cap or opaque unpacked ciphertext mathematically enforce high $u$.
- **Dissonance ($\text{Diss}$):** Cryptographic `dpkg` provenance ($d$) paired with a strong static hit ($b$) elevates $\text{Diss} \approx 0.97$, signaling *"review conflict"* rather than false alarm or silent suppression.
- **Mesh Bridge (Vovk & Wang, 2021):** Maps dependence-safe evidence into $e_{\text{deep}} = \exp(\min(2.15, 0.55 w_{\text{mal}}))$, matching `hearth-fusion::mesh::efuse::PER_PLANE_LOG_CAP`.

### 3.5 `HearthMesh` Value-of-Information Escalation (`P6`)
Extending Howard (1966) and Krause & Guestrin (2009) inside HearthMesh's existing `VoiGovernor` (`voi.rs`), automatic escalation emits `CueKind::DeepProbe` (`energy_cost = 4.50`, `token_cost = 1.50`) iff:
$$\text{VoI}_{\text{deep}} = \left(\log e_{\text{fast}} + \gamma \cdot u_{\text{fast}}\right)\Delta u_{\text{exp}} - \lambda(\text{power}) \cdot E_{\text{deep}} > 0$$
subject to the existing `25 ms` Race-to-Idle coalescer and `<= 21 wakes/min` Battery ceiling. Explicit user requests bypass the VoI threshold directly.

---

## 4. Complete Falsifiable Hypothesis Ledger (`H1`–`H12`)

Following HearthAV **Laws 1 & 2** (*pre-registered gates; honest `REJECTED` verdicts drive real engineering*), every hypothesis below reports its exact measured JSON value:

| ID | Exp | Hypothesis | Acceptance Gate | Exact Measured Result | Verdict |
| :---: | :---: | :--- | :--- | :--- | :---: |
| **`H1`** | 1 | Unmodified HearthProbe detects `>= 80%` of `E01`–`E09` deep-evasion probes. | `recall >= 80.0%` | **`2/9` (`22.22%`)** — missed bloated 40M/70M, low-entropy, 19B XOR, Python LOTL, Pickle RCE, GGUF SSTI | **`REJECTED`** |
| **`H2`** | 1 | Unmodified HearthProbe covers `>= 80%` of 16 deep-inspection dims with `0` T3/T4 OS FPs. | `cov >= 80% AND fp == 0` | **`3.0/16.0` (`18.75%`)**, **`4/60` (`6.67%`)** uncontextualized T3/T4 OS FPs | **`REJECTED`** |
| **`H3`** | 2 | Unmodified `hearthprobe.scan_file` detects payloads past `32 MiB` (`40/128/512 MiB`). | `3/3` detected | **`0/3`** detected | **`REJECTED`** |
| **`H4`** | 2 | Hybrid streaming PELT + anchor carve hits `4/4`, `err <= 64 KiB`, `heap < 16 MiB`, `mincore >= 90%`, `0` twin FP. | All 5 gates | **`4/4`**, **`0/3` FP**, **`0 B` error**, **`6.478 MiB` heap**, **`100.0%` (`4096 → 0`) `mincore` eviction** | **`ACCEPTED`** |
| **`H5`** | 3 | Current 0th-order `M0` ($H_1 > 7.65, \chi^2 < 400$) catches `>= 80%` of `C6`/`C7`/`C8`. | `recall >= 80.0%` | **`0.0%` (`0/60`)** | **`REJECTED`** |
| **`H6`** | 3 | Multi-metric `M1` hits `>= 95%` on `C6`/`C7`/`C8`, `<= 2%` benign FPR, `>= 90%` blind XOR len. | `rec>=95 & fpr<=2 & xor>=90` | **Recall `100.0%` (`60/60`)**, **XOR len `100.0%`**, **plaintext `100.0%`**, **BUT benign FPR `2.5%` (`1/40` on `C1_X86_CODE`)** | **`REJECTED`** *(→ revise XOR verify gate)* |
| **`H7`** | 4 | Naive extension + header magic hits `>= 85%` under Chameleon header-stripped attack. | `naive_cham >= 85.0%` | **`16.67%`** (`20/120`) | **`REJECTED`** |
| **`H8`** | 4 | Grammar + JS-Div + `dpkg` provenance + ML/AST + `HearthProc` linkage meet all gates. | All 6 gates | Intact **`100.0%`**, Chameleon **`90.83%` exact / `97.5%` macro**, ML/AST **`100%` / `0%` FP**, **`0`** unctx OS FP, **PID linked (`pidfd=True`)** | **`ACCEPTED`** |
| **`H9`** | 5 | Current `F0` fusion resists capped-file false reassurance and preserves monotonicity. | `fr == 0 AND viol == 0` | `F0_viol = 0`, **BUT `F0_fr = 10/10` (`100%` false `T0/0.0` collapse on capped files)** | **`REJECTED`** |
| **`H10`** | 5 | Subjective Logic `F1` + VoI `V2` hit `0` viol, `0` FR, diss. sep, `12/12` recall, `>= 5×` energy cut, `<= 21` wakes/min. | All 6 gates | **`0` viol**, **`0/10` FR**, **`diss_sep=True` (`0.9715` vs `0.0`)**, **`12/12`**, **`9.79×` lower (`25.66→2.62 J/hr`)**, **`1 wake/min`** | **`ACCEPTED`** |
| **`H11`** | 6 | Raw technical HearthProbe strings meet ordinary-user readability & completeness. | `FKGL<=7.5 & acr=0 & comp=6` | **`17.04` acronyms/100w**, **`0.50/6` complete** *(FKGL note in §5.6)* | **`REJECTED`** |
| **`H12`** | 6 | Deterministic plain-English realizer hits `FKGL<=7.5`, `0` acr, `6/6`, `0` reassur, `15/15` anti-spoof. | All 5 gates | **`FKGL 1.28` (`max 2.3`)**, **`FRE 99.75`**, **`0.00` acr/100w**, **`6/6`**, **`0` forbidden phrases**, **`15/15` (`100%`) anti-spoof** | **`ACCEPTED`** |

**Tally:** **`4 ACCEPTED` (`H4`, `H8`, `H10`, `H12`)**, **`8 REJECTED` (`H1`, `H2`, `H3`, `H5`, `H6`, `H7`, `H9`, `H11`)**. Note the genuine calibration win on **`H6`**: even after Miller-Madow adjustment brought recall to `100.0%` (`60/60`), **1 real x86 `.text` slice (`1/40 = 2.5%`) tripped our `ioc_ratio >= 3.0` rule without a plaintext-printability confirmation gate** — strictly exceeding the `2.0%` gate and yielding an immediate, principled Session 12 refinement!

---

## 5. Detailed Empirical Findings (Experiments 1–6)

### 5.1 Experiment 1 — Baseline & Capability Gap (`reports/exp1_results.json`)
Full breakdown in [`HEARTHPROBE_CAPABILITY_AUDIT.md`](HEARTHPROBE_CAPABILITY_AUDIT.md). Highlights:
- **Codebase ratio:** HearthProbe core = `42,509` LOC vs. ready cross-engine assets = `39,907` LOC (`0.939×`).
- **Host baseline (`n = 60`, `13.03 MiB`):** mean `9.323 ms`, p50 `2.351 ms`, p95 `24.051 ms`, max `220.004 ms`. `4/60` (`6.67%`) hit T3/T4 without provenance (`pop-system-updater`, `gnome-shell-perf-tool`, `ssh-add`, `grass78`). **`0/60`** emitted file nature or provenance.
- **Adversarial deep-evasion (`E01`–`E09`):** **`2/9` (`22.22%`)** recall. On `E05` (Python LOTL `socket.connect` + `dup2` + `subprocess`), standalone HearthProbe returned `T0/0.0` while **`hearthshell_python_ast.analyze_python_code` returned `detected=True` (`REVERSE_OR_BIND_SHELL:CRITICAL`)**. On `E09` (6 MiB script), Stage 4B ML returned **`0.0`** because the payload sat at midpoint `3 MiB`, outside its `128 KiB` head+tail window.
- **Diagnostic `E10`:** Current 4 KiB `(H1, chi2)` rule flagged **3 blocks** of benign headerless raw DEFLATE (`H1=7.9509, chi2=5094.22`) alongside **16 blocks** of CSPRNG (`H1=7.9971, chi2=262.98`).

### 5.2 Experiment 2 — Size-Invariant Streaming & Exact PELT (`reports/exp2_results.json`)
- **Initial discovery (ablation):** Pure 4D `(H1, chi2, eq, zero_ratio)` PELT localized `S_128MIB` and `S_512MIB` to **`0 B` error**, **but missed `S_1MIB` and `S_40MIB`** because benign structured log text and injected shell script share nearly identical 0th-order entropy. Pairing PELT with a boundary-safe **streaming anchor channel** (simulating Rust `hearth-probe`'s Aho-Corasick) brought recall to **`4/4` (`100%`)** with **`0/3` benign-twin FPs**.
- **Measured scaling & memory:**

| Case | Logical Size | Stream + PELT ms | Throughput | PELT Pruning Factor | Peak Py Heap | Loc Error | Outcome |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `S_1MIB_HIDDEN_SCRIPT` | `1 MiB` | `13.4 ms` | `84.4 MiB/s` | `32.4×` | `1.59 MiB` | **`0 B`** | **Caught** |
| `S_40MIB_BLOATED_PAYLOAD` | `40 MiB` | `286.4 ms` | `161.6 MiB/s` | `640.4×` | `1.94 MiB` | **`0 B`** | **Caught** (HP: Miss) |
| `S_128MIB_BURIED_CIPHER_ELF` | `128 MiB` | `143.9 ms` | `1,463.7 MiB/s` | `1,024.4×` | `3.29 MiB` | **`0 B`** | **Caught `T4/10.0`** (HP: Miss) |
| `S_512MIB_ISO_STASH` | `512 MiB` | `459.9 ms` | `1,526.8 MiB/s` | **`2,048.4×`** | **`6.48 MiB`** | **`0 B`** | **Caught `T4/10.0`** (HP: Miss) |
| `B_40MIB_UNIFORM_COMPRESS` | `40 MiB` | `697.1 ms` | `60.5 MiB/s` | `640.4×` | `1.07 MiB` | — | **Clean (`0` FP)** |
| `B_64MIB_ZERO_SPARSE` | `64 MiB` | `160.7 ms` | `484.4 MiB/s` | `512.4×` | `1.31 MiB` | — | **Clean (`0` FP)** |
| `B_32MIB_BENIGN_TEXT` | `32 MiB` | `287.5 ms` | `123.4 MiB/s` | `512.4×` | `1.73 MiB` | — | **Clean (`0` FP)** |

- **Live kernel page-cache proof (`mincore(2)` on `16 MiB` ext4 file):** After `os.fsync(fd)` (essential because Linux refuses to evict dirty un-flushed pages!), `POSIX_FADV_DONTNEED` evicted **`4,096 / 4,096` (`100.0%`)** resident pages.
- **Honest multi-GiB hypergeometric sampling bounds** (at conservative `123.4 MiB/s`, 64 KiB blocks):
  - `4 GiB` file, `1,000 ms` budget (`3.01%` read): **`P(hit) = 0.9995`** for `16 MiB` payload, `1.0000` for `64 MiB`, **only `0.3680` for `1 MiB`**.
  - `16 GiB` file, `1,000 ms` budget (`0.75%` read): **`P(hit) = 0.9995`** for `64 MiB`, `0.8491` for `16 MiB`, **only `0.1072` for `1 MiB`**.
  - `64 GiB` file, `1,000 ms` budget (`0.19%` read): **`P(hit) = 0.8482`** for `64 MiB`, `0.3757` for `16 MiB`, **only `0.0279` for `1 MiB`**.

> *Rust note:* Our Python prototype hit `123.4 MiB/s` median throughput on dense text/compressed files (`1,526.8 MiB/s` on sparse files). Moving streaming PELT + Aho-Corasick to zero-unsafe Rust (`hearth-probe`) should approach raw NVMe bandwidth (`1–3+ GiB/s`), making full scans of even multi-GiB images practical in a few seconds on AC power.

### 5.3 Experiment 3 — Information Theory & Blind Cryptanalysis (`reports/exp3_results.json`)
Across `160` real+synthetic `16 KiB` blocks (`20 × 8` classes):

| Class | $H_0$ | $H_1$ | $H_2$ | $H_\infty$ | $\chi^2$ | `mi_lag1` | `comp_ratio` | `h_even` / `h_odd` | `ioc_ratio` | `M0` | `M1` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `C1_X86_CODE` (benign) | 7.99 | 6.04 | 4.60 | 2.89 | 159,792 | 2.72 | 0.526 | 6.03 / 6.00 | 1.78 | 0/20 | 1/20 |
| `C2_TEXT_SCRIPTS` (benign) | 6.37 | 4.57 | 3.51 | 2.02 | 365,307 | 1.51 | 0.285 | 4.57 / 4.57 | 1.62 | 0/20 | 0/20 |
| `C3_ZLIB_COMPRESSED` | 8.00 | 7.98 | 7.97 | 7.49 | 342.0 | 2.25 | 0.994 | 7.97 / 7.97 | 1.51 | 19/20 | 19/20 |
| `C4_LZMA_COMPRESSED` | 8.00 | 7.99 | 7.98 | 7.56 | 263.4 | 2.21 | 1.001 | 7.98 / 7.98 | 1.43 | 20/20 | 20/20 |
| `C5_CSPRNG_ENCRYPTED` | 8.00 | 7.99 | 7.98 | 7.53 | 255.3 | 2.21 | 1.001 | 7.98 / 7.98 | 1.46 | 20/20 | 20/20 |
| `C6_LOW_ENTROPY_STUFFED` | 6.00 | **4.49** | 2.99 | 2.46 | 644,727 | 0.49 | 0.619 | **5.99 / 2.00** | 1.06 | **0/20** | **20/20** |
| `C7_BASE64_CIPHER` | 6.00 | **6.00** | 5.99 | 5.79 | 49,414 | **0.19** | **0.757** | 5.99 / 5.99 | 1.20 | **0/20** | **20/20** |
| `C8_REPEATING_XOR` | 7.92 | **7.30** | 6.83 | 5.38 | 24,536 | 3.37 | 0.645 | 7.29 / 7.29 | **30.02** | **0/20** | **20/20** |

**Three scientific insights captured in one table:**
1. **Why naive `M0` fails completely (`0/60`):** Byte-stuffing/nibble-packing drops $H_1$ to `4.49`, Base64 cipher holds $H_1 = 6.00$, and repeating-key XOR holds $H_1 = 7.30$ — all below `7.65`.
2. **Two real estimator pitfalls uncovered:** Our first draft missed `C7` because finite-sample bigram MI plug-in bias pushed `C7` to `0.186 > 0.15` (Miller-Madow correction!), and missed `C8` because repeating-key XOR artificially boosts `mi_lag1` to `3.37` even while **`ioc_ratio` jumps `18×` to `30.02`!** Meanwhile, `1/20` real x86 `.text` slice crossed `ioc_ratio >= 3.0` (`2.5%` benign FPR, honestly failing `H6`'s `<= 2.0%` gate) — easily eliminated in Session 12 by gating repeating-key XOR alerts on **recovered plaintext printability `>= 0.92`**.
3. **Shannon asymptotic limit confirmed empirically:** Headerless `C4_LZMA` and `C5_CSPRNG` are virtually indistinguishable on 16 KiB blocks (`comp_ratio = 1.0007` vs `1.0007`, `mi_lag1 = 2.2141` vs `2.2145`; pooled `C3+C4` vs `C5` AUC: `neg_chi2 = 0.7913`, `neg_mi = 0.7575`, `comp_ratio = 0.6875`). **Rule:** High entropy *without* headers must be labeled *"opaque compressed or encrypted region"* (elevating $u$), never asserted as malicious cipher!

### 5.4 Experiment 4 — File Nature, Chameleon, ML Artifacts & `HearthProc` Fusion (`reports/exp4_results.json`)
- **File nature (`n = 120` held-out real host files, 6 families):**
  - Intact (`ET_DYN` + magic + ext): naive **`100.0%`**, Deep **`100.0%`**.
  - **Chameleon attack** (first `256 B` stripped + spoofed `.png` extension): naive collapsed to **`16.67%`**, while zero-dependency **Jensen-Shannon Divergence** jumped to **`90.83%` exact / `97.50%` macro** (grouping stripped `elf_bin` + `shared_lib`, both genuine x86-64 machine code): `archive_comp 20/20`, `media_font 20/20`, `elf_bin 19/20`, `script 19/20`, `config_text 18/20`, `shared_lib 13/20 exact (20/20 macro)`.
- **`dpkg` Provenance calibration (`n = 60`, `675,366` index entries):** All `60/60` matched cryptographic MD5 sums. All **`4/4`** high static hits (`pop-system-updater`, `gnome-shell-perf-tool`, `ssh-add`, `exiftool`) reclassified cleanly as **contextualized dissonant OS binaries (`0` uncontextualized FPs!)**.
- **AI/ML artifacts & `HearthShell` AST (`n = 10`):** **`5/5` (`100.0%`) recall, `0/5` (`0.0%`) benign-twin FPR** (`pickle GLOBAL`, `pickle STACK_GLOBAL`, `GGUF Jinja2 SSTI`, `Python LOTL revshell` via `hearthshell_python_ast.analyze_python_code()["effects"]`, and `dpkg` MD5 mismatch vs clean dict pickle, valid `.safetensors`, clean `.gguf`, clean `.py`, verified ELF).
- **Live `HearthProc` linkage:** Spawned harmless `python3` subprocess linked cleanly via `/proc/<pid>/exe`, `cmdline`, script inode, and **`os.pidfd_open()` (`pidfd_pinned = True`)**.

### 5.5 Experiment 5 — Subjective Logic, Monotonicity & `HearthMesh` VoI (`reports/exp5_results.json`)
- **Adversarial monotonicity & false reassurance (`n = 50` trials):** `F0_viol = 0`, `F1_viol = 0`, **`F0_fr = 10/10`** (every capped file collapsed to `T0/0.0`!), **`F1_fr = 0/10`**.
- **Dissonance separation (identical static score `8.5`):**
  - `verified_os_binary`: `b = 0.3934, d = 0.4165, u = 0.1901,` **`dissonance = 0.9715`**, `e = 8.5849`
  - `unverified_tmp_implant`: `b = 0.7306, d = 0.0000, u = 0.2694,` **`dissonance = 0.0000`**, `e = 8.5849`
  - Opaque encrypted/unpacked block with zero positive evidence: **`u = 1.0000`** (never "clean"!).
- **60-minute `HearthMesh` `CueKind::DeepProbe` VoI simulation (`5,132` events):**
  - `V0` (Eager DeepProbe): `25.66 J/hr`, `5,132` escalations, `12/12` threats.
  - `V1` (Fast only): `2.566 J/hr`, `0` escalations, **`2/12` threats**.
  - **`V2` (VoI-governed, Battery):** **`2.62 J/hr` (`9.79×` lower than `V0`!)**, `12` escalations, **`12/12` (`100%`) threats**, `100.0%` routine & dev-storm clamped, **`max_wakes = 1/min`** (`<= 21/min` ceiling!).
  - **`V2` (VoI-governed, AC):** `2.6335 J/hr` (`9.74×` lower), `15` escalations, **`12/12` threats**, `97.5%` storm clamped, `max_wakes = 2/min`.

### 5.6 Experiment 6 — Plain-English Realizer & Anti-Spoofing (`reports/exp6_results.json`)
- **Readability & completeness (`n = 60` scenarios):**
  - Raw technical strings: **`17.04` unexplained acronyms/100w**, **`0.50 / 6` completeness**. *(Methodological note: classic Flesch-Kincaid returns artificially low `FKGL = 0.0` on punctuation-free uppercase token strings containing dotted paths like `libc.so.6`; acronym density and 6-question completeness are the valid diagnostic metrics for raw logs.)*
  - Deterministic DeepProbe plain-English realizer: **`FKGL = 1.28` (`max = 2.3`)**, **`FRE = 99.75`**, **`0.00` unexplained acronyms/100w**, **`6.00 / 6` completeness**, **`0` forbidden reassurance phrases** (caught and eliminated `"no risk"` substring matches during testing!).
- **Hostile UI-spoofing neutralization (`n = 15` payloads):** **`15/15` (`100.0%`)** via `hearthprobe_explain.sanitize_display_text()` (ANSI CSI/OSC/DCS, 8-bit C1 CSI, BiDi RLO/LRO, Unicode Tags, LF/CRLF/TAB/LS/PS log forging, Pango XML `<span>`, ZWJ, NUL, and 4 KiB truncation).
- **Sample realized output (`dissonant_os`):**
  > *"updater-0 is a system update program. Origin: it matches an official system pack. Risk score is 38 out of 100. A code check saw rare low level steps. That conflicts with its trusted pack stamp. How sure we are: We read 95% of the file. Some parts stay unread, so doubt is 12%. Running now: no active task is using this file. What to do: keep watch on it, and review why it runs if unexpected."*

---

## 6. Concrete Production Implementation Proposals (`P1`–`P8`)

### `P1` — Size-Invariant Streaming & Exact PELT Engine
- Add a dedicated streaming mode (`stream_deep_scan`) using pinned `os.pread()` + `os.fsync()`-aware `POSIX_FADV_DONTNEED` (`100%` eviction proven in Exp 2) with **Tier S (`<= 32 MiB`: full pass)**, **Tier M (`32 MiB–2 GiB`: full streaming Aho-Corasick + exact $O(n)$ PELT + carved deep pass)**, and **Tier L (`> 2 GiB`: full streaming on AC request, or time-budgeted hypergeometric stratified sampling on Battery with explicit $P(\text{hit})$ disclosure)**.
- Mirror PELT + streaming anchor windowing inside zero-unsafe Rust `hearth-probe` (`src/deep/stream.rs`, `src/deep/pelt.rs`) to reach NVMe line rates (`1–3+ GiB/s`).

### `P2` — Higher-Order Info-Theory & Blind Cryptanalysis Upgrade
- Add `H0..H_inf` Rényi spectrum, Miller-Madow-corrected bigram MI, NCD, even/odd/non-zero sub-stream packing checks, Base64-cipher compressibility ratio, and **Friedman IoC repeating-key XOR recovery** (`lengths 2–64`, **gated on recovered plaintext printability `>= 0.92`** to close `H6`'s `2.5%` x86 `.text` FP!).
- Enforce the **Shannon limit labeling rule**: never label headerless uniform blocks as "encrypted malware" — emit *"opaque compressed or encrypted region"* and elevate $u$.

### `P3` — High-Confidence File Nature, LangSec & AI/ML Artifact Engine
- Combine strict grammar validation (`ELF e_type`, `DT_SONAME`, FDO `.note.package`, Go/Rust SBOM, archive headers) with **Jensen-Shannon Divergence centroids** (`90.83%` exact / `97.5%` macro under 256 B stripped Chameleon attacks).
- Ship zero-execution **AI/ML artifact parsers**: `pickletools.genops` VM opcode auditor (`GLOBAL` + `STACK_GLOBAL` + `REDUCE`/`OBJ`/`NEWOBJ`), strict `.safetensors` uint64/offset bounds validator, and `.gguf` v2/v3 metadata + `chat_template` Jinja2 SSTI detector.

### `P4` — Bidirectional Cross-Engine Fusion (`HearthProc` + `HearthShell` + `HearthMem` + `HearthProvenance`)
- Wire `HearthProbe Deep` to call:
  1. **`HearthShell` specialists** (`hearthshell_python_ast`, `hearthshell_powershell`, `hearthshell_pdg`, `hearthshell_dsl`, `hearthshell_binary_explain`) — immediately closing `E05`!
  2. **`HearthProc` provenance oracle** (`proc_inspect_vocab.py` / `hearth-provenance`) for `dpkg`/RPM/`pacman`/Flatpak ownership & hash integrity — eliminating uncontextualized OS FPs (`4 → 0`!).
  3. **Live `HearthProc` + `HearthMem` link** checking if the file's `(dev, ino)` is currently executed, `mmap`'d, unlinked, `memfd`-backed, or exhibiting anonymous RWX unpacked code vs disk.
  4. **One-click "Deep Probe File"** action inside HearthAV's Process Inspector (`desktop_processes.py`) and Review drawer (`desktop_review.py`).

### `P5` — Subjective Logic $(b, d, u, a)$, Monotone Risk & `e_deep` Scoring Engine
- Emit a rich multi-axis verdict instead of a bare float:
  - `risk_score_100` (`0–100`, monotone non-decreasing in $w_{\text{mal}}$),
  - `confidence_pct` (`(1 - u) * 100`), `coverage_pct`,
  - `opinion = (b, d, u, a)`, `dissonance` (`0.0–1.0`), `epistemic_tier` (`E0–E4`),
  - `e_deep` (capped at `PER_PLANE_LOG_CAP = 2.15` for `HearthMesh` compatibility).

### `P6` — `HearthMesh` `CueKind::DeepProbe` VoI Escalation & Opt-In MicroVM Gate
- Add `CueKind::DeepProbe` to `HearthAV/core/crates/hearth-fusion/src/mesh/voi.rs`, `hearth_mesh_rules.py`, and `hearth_mesh.py` (`energy_cost = 4.50`, `token_cost = 1.50`, anti-echo `cue_seq` verification, `25 ms` coalescing, `<= 21 wakes/min` Battery ceiling).
- Surface an **opt-in "Detonate in Isolated MicroVM"** button (`hearthshell_detonate.py`, requiring `/dev/kvm` + explicit user click) **only** for extreme-uncertainty opaque binaries (`u >= 0.65` and unverified origin).

### `P7` — Plain-English Progressive-Disclosure UX & CLI
- Add `hearthav deep-probe <path>` CLI (with `--json` and `--budget-ms`) and a GTK 3 Zoom-0 / Zoom-1 / Zoom-2 panel answering all **6 questions** (*what it is, origin, risks & contrastive reason, certainty & unread gaps, live running status, next steps*) with `FKGL <= 7.0`, `0.00` unexplained acronyms/100w, automated `FORBIDDEN_REASSURANCE_PHRASES` CI assertion, and `sanitize_display_text()` on every untrusted string.

### `P8` — Modularity, Flat Shipping & Confinement Contract
Strictly obeying `AGENTS.md` and `DEVELOPMENT.md` (flat `src/<domain>/`, `<= 2,000` LOC Py, `<= 2,500` LOC Rust, `#![forbid(unsafe_code)]`, zero cycles, 100% docstrings):
- **New flat Python modules (`HearthAV/src/scanning/`):**
  - `hearthprobe_deep_rules.py` (~500 LOC, Layer 1 leaf): Subjective Logic `(b, d, u, a)`, Rényi/MI/NCD/IoC math, JS-divergence centroids, Pickle/Safetensors/GGUF zero-exec parsers, plain-English 6-question realizer.
  - `hearthprobe_deep_stream.py` (~450 LOC, Layer 1/2): `os.pread()` + `POSIX_FADV_DONTNEED` streaming reader, exact $O(n)$ PELT segmenter, boundary-safe anchor scanner, hypergeometric sampling bounds.
  - `hearthprobe_deep.py` (~600 LOC, Layer 2 coordinator): Two-speed orchestrator fusing `hearthprobe`, `HearthShell` specialists, `HearthProc` provenance/live-PID linkage, `HearthMem` disk-vs-RAM hint, and `e_deep` output.
- **New Rust submodules (`HearthAV/core/crates/hearth-probe/src/deep/`):** `mod.rs`, `stream.rs`, `pelt.rs`, `infotheory.rs`, `ml_artifacts.rs`, `subjective.rs` + `tests.rs` (zero `unsafe`, zero panics).
- **Registration checklist:** `HearthAV/docs/subsystems.json`, `guard.py` (`SOURCES` & `SHELL_MODULES` if shared), `recovery.py` (`RUNTIME`), `packaging/build-setup.py` (`desktop_sources()`), plus `python3 HearthAV/tools/gen_docs.py --check` (`EXIT 0`).

---

## 7. Dedicated Future R&D Roadmap

### 7.1 Immediate Next Session — Session 12 (`research/hearthprobe_deep_v1/`)
Execute formal verification inside the air-gapped KVM VM lab (`HearthAV/tests/vm/hearthshell_vm_lab/vm_runner.py`) following Laws 1–7 with **10 quantitative gates (`DEFENSE_METRICS_SPEC.md`)**:
1. **`DER`** (Deep-Evasion Recall across 40+ bloated/low-entropy/XOR/ML/LOTL vectors): `>= 98.0%`.
2. **`XOR_FPR`** (Printability-gated blind XOR false-positive rate on 200+ real ELFs/scripts, fixing `H6`): `0.0%`.
3. **`NAT_ACC`** (File-nature accuracy: intact `>= 99.5%`, 256 B stripped Chameleon macro `>= 96.0%`).
4. **`LOC_ERR`** (PELT+anchor localization error on 1 MiB–1 GiB synthetic fixtures): `<= 64 KiB`, `heap <= 32 MiB` (Rust `<= 8 MiB`).
5. **`MONO`** (Adversarial padding/prose/comment monotonicity violations): `0`.
6. **`FRR`** (False reassurance rate on capped/opaque files + forbidden phrases): `0.0%`.
7. **`DISS_SEP`** (Dissonance AUC separating verified OS binaries vs unverified `/tmp` implants): `>= 0.99`.
8. **`VOI_BEEP`** (Battery energy reduction vs eager `>= 8×`, `<= 21 wakes/min`, `100%` grey-zone recall).
9. **`RQ` + `UIINJ`** (`FKGL <= 7.0`, `0.00` acronyms/100w, `6/6` complete, `100%` anti-spoofing).
10. **`PYRS` + `ZREG`** (`100%` Python ↔ Rust parity, `0` regressions on Session 3 603-case suite, `gen_docs.py --check` `EXIT 0`).

Plus a **read-only Independent Red-Team Wargame (Laws 4 & 5)** probing SHA-256-disjoint parser-differential polyglots, nested Pickle/Safetensors bypasses, split-boundary streaming anchors, crafted PELT-pruning worst-case waveforms, fake `dpkg` metadata, and 12 unseen generalization variants.

### 7.2 Deep Dedicated R&D Tracks (`R1`–`R6`, Long-Horizon)
- **`R1` — Adversarial-Monotone Tiny-Magika Content-Type Model:** Train and quantize a compact (`< 2 MiB`, zero-unsafe Rust inference) byte-level neural content-type classifier modeled on Google Magika (2024) with monotone constraints (Incer et al., 2018) to push stripped Chameleon exact accuracy from `90.8%` toward **`> 99%`** across 100+ formats without cloud calls.
- **`R2` — Zero-Execution Binary Lifting & Weisfeiler-Lehman CFG Graph Kernels:** Lift stripped ELF/WASM/eBPF machine code into compact basic-block control-flow graphs and compute WL graph kernels (Shervashidze et al., 2011) to detect semantic malware variants immune to instruction reordering, compiler changes, and dead-code stuffing.
- **`R3` — Automated LangSec Differential Fuzzing Harness:** Continuously fuzz `HearthProbe Deep` parsers against real reference consumers (`glibc ld.so`, `unzip`, `tar`, `poppler`, PyTorch/Safetensors/llama.cpp loaders) to systematically discover and eradicate Werewolf parser differentials (Jana & Shmatikov, 2012).
- **`R4` — Differential Disk-vs-Memory Unpacking Oracle:** Unify `HearthProbe Deep` with `HearthMem v1` and opt-in ephemeral `KVM MicroVM` detonation (`hearthshell_detonate.py`) to defeat arbitrary Mantovani (NDSS 2020) low-entropy custom packers that are provably opaque to pure static analysis.
- **`R5` — Deep AI/ML Model Supply-Chain Analysis:** Expand beyond Pickle/Safetensors/GGUF headers to full abstract interpretation of the Pickle stack VM (tracking `getattr`/`importlib`/chained `REDUCE`), ONNX/TensorRT operator-graph inspection, and Trojaned tokenizer/LoRA/chat-template supply-chain checks.
- **`R6` — Human-Centered Empirical Calibration Study:** Run a paired controlled user study comparing classic "Clean / Suspicious" scalars against `HearthProbe Deep`'s Subjective Logic $(b, d, u)$ uncertainty, Dissonance badge, and 6-question plain-English cards — measuring threat recognition accuracy, false-alarm fatigue (*Crying Wolf*), and calibrated trust on unread/opaque large files.

---

## 8. Reproducibility & Raw Artifacts

All scripts and exact JSON reports live in `research/proposals/hearthprobe_deep_v1/`:
- [`LITERATURE_REVIEW.md`](LITERATURE_REVIEW.md) — 38 verified peer-reviewed & specification references
- [`HEARTHPROBE_CAPABILITY_AUDIT.md`](HEARTHPROBE_CAPABILITY_AUDIT.md) — Exact LOC, size caps, 16-dim matrix & cross-engine asset audit
- [`experiments/exp1_capability_gap_and_baseline_audit.py`](experiments/exp1_capability_gap_and_baseline_audit.py) → [`reports/exp1_results.json`](reports/exp1_results.json)
- [`experiments/exp2_large_file_streaming_and_pelt.py`](experiments/exp2_large_file_streaming_and_pelt.py) → [`reports/exp2_results.json`](reports/exp2_results.json)
- [`experiments/exp3_advanced_info_theory_and_cryptanalysis.py`](experiments/exp3_advanced_info_theory_and_cryptanalysis.py) → [`reports/exp3_results.json`](reports/exp3_results.json)
- [`experiments/exp4_file_nature_provenance_and_proc_fusion.py`](experiments/exp4_file_nature_provenance_and_proc_fusion.py) → [`reports/exp4_results.json`](reports/exp4_results.json)
- [`experiments/exp5_subjective_logic_fusion_and_mesh_voi.py`](experiments/exp5_subjective_logic_fusion_and_mesh_voi.py) → [`reports/exp5_results.json`](reports/exp5_results.json)
- [`experiments/exp6_plain_english_nlg_and_ux_safety.py`](experiments/exp6_plain_english_nlg_and_ux_safety.py) → [`reports/exp6_results.json`](reports/exp6_results.json)

To reproduce all six experiments offline without modifying `HearthAV/`:
```sh
python3 research/proposals/hearthprobe_deep_v1/experiments/exp1_capability_gap_and_baseline_audit.py
python3 research/proposals/hearthprobe_deep_v1/experiments/exp2_large_file_streaming_and_pelt.py
python3 research/proposals/hearthprobe_deep_v1/experiments/exp3_advanced_info_theory_and_cryptanalysis.py
python3 research/proposals/hearthprobe_deep_v1/experiments/exp4_file_nature_provenance_and_proc_fusion.py
python3 research/proposals/hearthprobe_deep_v1/experiments/exp5_subjective_logic_fusion_and_mesh_voi.py
python3 research/proposals/hearthprobe_deep_v1/experiments/exp6_plain_english_nlg_and_ux_safety.py
```
