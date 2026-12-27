# HearthProbe Deep v1: Size-Invariant Streaming, Dual-Gated Cryptanalysis, Abstract ML-Artifact Interpretation, and Epistemic Uncertainty for On-Request & VoI-Governed Linux APT Defense

**Date:** December 27, 2026  
**Program:** HearthAV Research Session 13 (`research/hearthprobe_deep_v1/`, graduating Proposal `hearthprobe_deep_v1`)  
**Branch:** `research/hearthprobe-deep-v1` (base `main` @ `50884c0`)  
**Verification:** Air-gapped Linux `6.8.0-163-generic` KVM guest (`hearthav-kvm-testvm:v1`, `-nic none`, Landlock ABI v4) + independent 2-round read-only Red-Team audit (**`UNCONDITIONAL ACCEPT`**, `116/116` adversarial, `24/24` benign twins = `0.00%` FPR, `0` SHA-256 overlap, `12/12` structural root causes closed)

---

## Abstract

Protecting ordinary Linux desktop users against AI-assisted Advanced Persistent Threats (APTs) and novel malware requires deep static investigation that neither slows down daily workflows nor drains laptop batteries. Existing fast-path scanners (`HearthProbe Fast`) achieve strong bounded triage accuracy, yet empirical baseline testing inside an air-gapped KVM VM exposes four structural failure modes: fixed byte caps (`32 MiB` Python / `64 MiB` Rust / `128 KiB` ML window) yield **`25.0%` deep-evasion recall (`DER`)**; 0th-order Shannon entropy misses Mantovani-style low-entropy packing while unverified blind XOR produces **`13.64%` benign-twin false positives**; scalar `[0..10]` scoring collapses capped/opaque files to false `T0/0.0` reassurance (**`FRR = 100.0%`**) and fails to separate verified OS binaries from unverified `/tmp` implants (**`DISS_AUC = 0.50`**); and eager deep scanning violates laptop wake-rate and energy budgets.

We present **`HearthProbe Deep v1`**, a battery-optimal (`0.0 J/hr` idle) second inspection tier triggered strictly on explicit user request or by **`HearthMesh`'s Value-of-Information (`VoI`) governor (`CueKind::DeepProbe`, `energy_cost = 4.50`, `token_cost = 1.50`)**. Integrating 50 peer-reviewed and specification foundations, we contribute: (1) sparse-skipping (`SEEK_DATA`/`SEEK_HOLE`), `fsync`-guarded `POSIX_FADV_DONTNEED`, exact $O(n)$ PELT + Haar structural entropy wavelet + nonparametric sequential **`e-detector`** early-exit streaming with priority/diversity-aware anchor carving (`LOC_ERR = 0.01 KiB`, `2.621 MiB` peak heap); (2) higher-order Rényi / Miller-Madow MI analysis paired with **dual-gated Friedman IoC blind XOR** (both ASCII and binary ELF recovery, **`0.00%` benign-twin FPR**) and **Aghakhani-safe opaque labeling**; (3) a bounded zero-execution **PickleBall-inspired abstract stack VM** (handling `MEMOIZE`/`GET` aliasing, `EXT1/2/4`, `NEWOBJ_EX`, `BUILD`, Sleepy-Pickle hooks, fail-closed memo-flood detection, disguised non-`.pkl` PyTorch ZIP members, strict `.safetensors` trailing-data/overlap checks, and linear-time `.gguf` v2/v3 Jinja2 SSTI scanning); (4) bidirectional cross-engine fusion (`HearthShell` AST/PDG/PS/binary specialists, multi-distro `dpkg`/FDO/`pacman` provenance, live `HearthProc`/`HearthMem` `(st_dev, st_ino)` + `os.pidfd_open()` linkage); and (5) monotone **Subjective Logic `(b, d, u, a)`** fusion with a deterministic 6-question plain-English realizer (`FKGL <= 5.5`, `0.00` acronyms/100w, `5.18 ms` 256 KiB ReDoS).

Across our 10-KPI controlled ablation ladder (`M0` → `M6★`), composite performance improves from **`46.33%`** (`M0`) to **`98.52%`** in the KVM VM (`9/9` Python↔Rust parity checks) and **`99.52%`** on the host (`10/10` checks including `gen_docs.py --check` `EXIT 0`), cutting deep-scan energy **`9.79×`** at `<= 1` wake/min with `100%` grey-zone recall.

---

## 1. Threat Model & Ethical Imperative

Modern Linux endpoints face AI-automated attackers capable of generating polymorphic living-off-the-land scripts, padding payloads past static byte caps (MITRE T1027.001), hiding execution in deserialization VMs (`pickle`, PyTorch `.pt`/`.ckpt`, `.gguf` `chat_template`), masquerading headers as benign media (`Chameleon`, Jana & Shmatikov 2012), and exploiting uncontextualized false alarms (*Crying Wolf*, Sunshine et al. 2009) to train users to dismiss genuine warnings.

`HearthProbe Deep v1` is designed around an ethical usability invariant: **do not interrupt ordinary work**. Routine hot paths remain untouched inside `HearthProbe Fast`; `HearthProbe Deep` consumes **`0.0 J/hr` idle** and executes zero untrusted code.

---

## 2. Scientific Architecture & Mathematical Foundations

### 2.1 Size-Invariant Streaming, Exact PELT, Haar Wavelets & Sequential `e-Detectors`
For arbitrary files, `stream_deep_scan()` pins the target with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and verifies `S_ISREG(fstat(fd).st_mode)` (`RC-03`). It skips sparse holes via `SEEK_DATA`/`SEEK_HOLE` (accounting skipped zeros cleanly rather than reporting them as blind spots), evicts clean pages via `fsync`-aware `POSIX_FADV_DONTNEED`, and runs:
- **Exact $O(n)$ L2 SSE PELT** (Killick, Fearnhead & Eckley, JASA 2012) with $K=0$ admissible pruning.
- **Haar structural entropy wavelet energy** (Sorokin 2011; Baysa, Low & Stamp 2013) detecting localized distributional anomalies.
- **Nonparametric sequential `e-detectors`** (Shin, Ramdas & Rinaldo 2023/2024) providing Battery-optimal early stopping *only* after verified malicious evidence crosses threshold (never stopping early on benign decoy prefixes).
- **Priority- and diversity-preserving anchor carving** (`MAX_CARVE_REGIONS = 32`, capped low-priority repeats) preventing decoy comment floods from blinding real implants (`RC-04`).
- **Exact Cochran finite-population hypergeometric hit probability** $P(\text{hit} \ge 1)$ when time-budgeted on multi-GiB files (Cochran 1977).

### 2.2 Higher-Order Info-Theory, Dual-Gated Blind XOR & Aghakhani-Safe Epistemic Separation
Moving beyond scalar Shannon entropy $H_1$ (Shannon 1948), `hearthprobe_deep_rules.py` computes Rényi $(H_0, H_1, H_2, H_\infty)$ (Rényi 1961), Miller-Madow bias-corrected lag-1 bigram MI (Miller 1955; Paninski 2003), compressibility/NCD (Cilibrasi & Vitányi 2005), and even/odd/non-zero sub-stream tests defeating Mantovani low-entropy packing (Mantovani et al., NDSS 2020).

Two critical scientific safeguards close prior blind spots:
1. **Aghakhani-Safe Opaque Labeling** (Aghakhani et al., NDSS 2020): Headerless uniform high-entropy data is labeled *"opaque compressed or encrypted region"* — raising epistemic uncertainty $u$ rather than claiming "encrypted malware."
2. **Dual-Gated Friedman IoC Blind XOR** (Friedman 1922): Requires peak `ioc_ratio >= 3.0` (with `q25` baseline floored at `1/256`), skips already-coherent structured text (JSON/CSV/YAML/TOML/XML/SQL with `< 0.5%` NULs), demands strict coherence improvement (`+0.75`) for plaintext recovery, and adds dominant-byte (`0x00`, `0x90`, `0xCC`) binary recovery for XOR-encoded ELFs (`ioc_ratio >= 10.0`, validated `EI_CLASS`/`e_type`/`e_machine`). This eliminates both Proposal `H6`'s `2.5%` x86 `.text` FP and Red-Team `RC-02`'s JSON/CSV/Safetensors FPs (**`0.00%` FPR** across `44` dev + `24` Red-Team benign twins!).

### 2.3 Zero-Execution AI/ML Supply-Chain Analysis (PickleBall & Sleepy Pickle)
Inspired by *PickleBall* (Kellass et al., ACM CCS 2025) and *Sleepy Pickle* / *Fickling* (Trail of Bits 2024), our bounded static auditors never deserialize untrusted models:
- **Abstract Pickle Stack VM:** Tracks `GLOBAL`, `STACK_GLOBAL`, `INST`, `EXT1/2/4`, `REDUCE`, `NEWOBJ`/`NEWOBJ_EX`, `BUILD`, `MEMOIZE`/`BINPUT`/`LONG_BINPUT`/`GET` aliasing, and Sleepy-Pickle attribute/hook tampering (`setattr`, `getattr`, `importlib`, `operator.attrgetter`, `register_forward_hook`). Exhausting `PICKLE_MAX_MEMO = 4096` fails closed (`pickle.memo_limit_exceeded`, `RC-07`).
- **PyTorch ZIP Auditing:** Extension-independent (`PK\x03\x04` / EOCD), peeks disguised non-`.pkl` members with zip-bomb ratio protection (`RC-08`, `RC-09`) without decompressing tensor weights.
- **Strict `.safetensors` Validation:** Checks uint64 header bounds, non-overlapping spans, malformed JSON, and unreferenced trailing bytes beyond `max_end` (`RC-10`).
- **Linear-Time `.gguf` v2/v3 Jinja2 SSTI Scanner:** Replaces bounded regexes with an `O(n)` brace extractor (up to `16 KiB`, `\xHH`/`\uHHHH` unescaping) and `4,096`-element string-array cap (`RC-11`).

### 2.4 Monotone Subjective Logic `(b, d, u, a)`, Cross-Engine Fusion & Plain-English UX
Replacing bare scalar risk scores, `HearthProbe Deep` computes binomial Subjective Opinions $\omega = (b, d, u, a)$ (Jøsang 2016; Jøsang, Cho & Chen 2018) with strictly monotone `risk_score_100 = 100 * w_mal / (w_mal + 2.0)` (Incer et al. 2018), anytime-valid $e_{\text{deep}} = \exp(\min(2.15, 0.55\,w_{\text{mal}}))$ (Vovk & Wang 2021), and dissonance $\text{Diss}(\omega) = 2\min(b,d)/(b+d+\epsilon)$ separating verified OS packages from tampered/unverified implants (**`DISS_AUC = 1.00`**).

`HearthMesh` escalates via `CueKind::DeepProbe` (`energy_cost = 4.50`, `token_cost = 1.50`, `25 ms` coalescing, `<= 21 wakes/min` Battery ceiling, anti-echo `cue_nonce`) following Howard (1966), Krause & Guestrin (2009), Horowitz (2014), and Le Sueur & Heiser (2011). Deterministic Zoom-0/1/2 templates (Reiter & Dale 2000; Miller 2019) answer all 6 ordinary-user questions with zero unexplained acronyms and `FORBIDDEN_REASSURANCE_PHRASES` CI enforcement.

---

## 3. Empirical Results & Controlled Ablation (`M0` → `M6★`)

Full tables, raw JSON reports, and 300 DPI plots reside in [`../hearthprobe_deep_v1/FINAL_REPORT.md`](../hearthprobe_deep_v1/FINAL_REPORT.md).

- **`M0` (`HearthProbe Fast`, KVM):** `46.33%` (`DER=25.0%`, `FRR=100.0%`, `LOC=524,288 KiB`, `DISS_AUC=0.50`, `VOI=8.33%`, `RQ=50.0%`).
- **`M2` (Unverified IoC draft, KVM):** `50.70%` (`XOR_BTFR=13.64%` — empirically falsified!).
- **`M3` (Stream A standalone, KVM):** `95.36%` (`DER=89.58%`, `XOR_BTFR=0.0%`, `LOC=0.01 KiB`, `MONO=0`, `FRR=0.0%`, `DISS_AUC=1.00`, `VOI=100.0%`, `RQ=100.0%`).
- **`M4` (Streams A+B, KVM):** `97.02%` (`DER=100.0%`).
- **`M6★` (Post-Red-Team Hardened):** **`98.52%`** KVM (`9/9` Python↔Rust parity checks; root docs unpacked in VM) / **`99.52%`** Host (`10/10` incl. `gen_docs.py --check` `EXIT 0`).
- **Energy & Wake Physics:** `9.79×` lower energy than eager `M1`, `<= 1` wake/min on Battery (`<= 21/min` ceiling), `12/12` grey-zone threats escalated, `0.0 J/hr` idle.
- **Honest Shannon Bound (`NAT_ACC = 95.24%`):** `42/42` intact (`100%`), `38/38` structurally identifiable stripped Chameleons (`100%`), and `4` headerless `4 KiB` SHAKE-256 CSPRNG `.safetensors`/`.gguf` tails mathematically indistinguishable from compressed archives.

---

## 4. Independent Adversarial Red-Team Convergence (Laws 4 & 5)

Round 1 (`6dfb562`, `80/100` adv, `16/19` twins, **`REVISE`**) exposed 12 genuine root-cause bugs (`RC-01`–`RC-12`) including container-corrupting NUL stripping, structured-text XOR FPs, symlink/FIFO safety gaps in `stream_deep_scan`, decoy anchor flooding, mid-script carved slicing, 128 KiB comment-flood monotonicity drops, silent pickle memo exhaustion, disguised ZIP/proto-0 members, unreferenced `.safetensors` tails, GGUF regex/array caps, and binary ELF / ASCII-preserving XOR misses.

Blue-Team (`6b1b615` → `23b2ff4`) resolved all 12 structurally with zero special-casing. Round 2 (`1276bb2`, **`UNCONDITIONAL ACCEPT`**) re-verified Round 1 at **`100/100` adv + `19/19` twins (`0.00%` FPR, `5.175 ms` ReDoS)** and passed **`16/16` brand-new unseen generalization probes + `5/5` new benign twins (`0.00%` FPR)** with **`0` SHA-256 overlap** and **`0` new defects**.

---

## 5. Limitations & Future Work

- **Synthetic fixtures only** (RFC 2606 / RFC 5737); no wild malware executed.
- **Rust toolchain absence:** `cargo`/`rustc` were absent on this host; zero-unsafe Rust modules (`hearth-fusion::mesh/{efuse,voi,mod}.rs`, `hearth-probe/src/deep/*.rs`, `hearthd/src/service.rs`) were statically parity-verified and await compilation on a Rust-enabled builder.
- **Long-horizon R&D tracks (`R1`–`R6`):** quantized Tiny-Magika Rust content-type model (`R1`), Weisfeiler-Lehman CFG kernels (`R2`), LangSec differential fuzzing (`R3`), disk-vs-memory unpacking oracle (`R4`), deeper Pickle/ONNX abstract interpretation (`R5`), and human-centered calibration study (`R6`).

---

## References

All 50 peer-reviewed & specification citations are cataloged in [`../hearthprobe_deep_v1/LITERATURE_REVIEW.md`](../hearthprobe_deep_v1/LITERATURE_REVIEW.md), including:
Shannon (1948), Rényi (1961), Mantovani et al. (NDSS 2020), Aghakhani et al. (NDSS 2020), Sorokin (2011), Baysa, Low & Stamp (2013), Cilibrasi & Vitányi (2005), Miller (1955), Paninski (2003), Friedman (1922), Shin, Ramdas & Rinaldo (2023/2024, arXiv:2203.03532), Killick, Fearnhead & Eckley (JASA 2012), Truong, Oudre & Vayatis (2020), Page (1954), Cormode & Muthukrishnan (2005), Aho & Corasick (1975), Cochran (1977), Jana & Shmatikov (IEEE S&P 2012), Sassaman et al. (2013), Lin (1991), Fratantonio et al. (ICSE 2025, Magika, arXiv:2409.13768), Garfinkel (2007), Kellass et al. (ACM CCS 2025, PickleBall, arXiv:2508.15987), Trail of Bits (Fickling / Sleepy Pickle 2023–2025), Jøsang (2016), Jøsang, Cho & Chen (IEEE FUSION 2018), Incer et al. (ACM IWSPA 2018), Vovk & Wang (Annals of Statistics 2021), Angelopoulos et al. (ICLR 2024), Howard (1966), Krause & Guestrin (JAIR 2009), Horowitz (IEEE ISSCC 2014), Le Sueur & Heiser (USENIX ATC 2011), Wang et al. (DSN 2005), Cozzi et al. (IEEE S&P 2018), Shervashidze et al. (JMLR 2011), Reiter & Dale (2000), Miller (2019), and Sunshine et al. (USENIX Security 2009).
