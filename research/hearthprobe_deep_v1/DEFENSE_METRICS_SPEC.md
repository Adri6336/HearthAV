# Defense Metrics Specification: `HearthProbe Deep v1` (Session 13)

**Program:** Session 13 — `HearthProbe Deep v1` (`research/hearthprobe_deep_v1/`, implementing & advancing Proposal `hearthprobe_deep_v1`)  
**Branch:** `research/hearthprobe-deep-v1` (base `main` @ `50884c0` — **`main` untouched**)  
**Methodology:** HearthAV Adversarial Scientific Method (Laws 1–7, air-gapped Linux `6.8.0-163-generic` KVM guest `hearthav-kvm-testvm:v1`, `-nic none`, Landlock ABI v4, unprivileged `uid=1000`)  
**Date:** December 27, 2026

---

## 1. Moved-Goalpost Evaluation Philosophy

Proposal `hearthprobe_deep_v1` proved via six feasibility experiments that standalone `HearthProbe Fast` (`42,509` LOC) achieves `100.00%` on Session 3's bounded 603-case suite, yet collapses to **`2/9` (`22.22%`)** on deep-evasion vectors (bloated `>32/64 MiB`, low-entropy stuffed packers, unseen repeating-key XOR, Pickle RCE, GGUF Jinja2 SSTI, Python LOTL), emits **`4/60` (`6.67%`)** uncontextualized `T3/T4` alarms on real `dpkg`-verified OS binaries, and silently collapses capped reads to `T0 / 0.0`. Moreover, Proposal hypothesis `H6` was honestly **`REJECTED`** because blind Friedman IoC XOR tripped `1/40` (`2.5%`) real x86 `.text` slices without a printability/magic verification gate.

Session 13 **moves the goalpost** across five harder, real-world AI-APT defense dimensions:
1. **Nonparametric sequential `e-detector` early-exit + `SEEK_DATA`/`SEEK_HOLE` sparse skipping + exact $O(n)$ PELT + Haar wavelet structural entropy** (*Shin, Ramdas & Rinaldo 2023/2024; Killick et al. 2012; Sorokin 2011; Baysa, Low & Stamp 2013*).
2. **Dual-gated blind repeating-key XOR + Aghakhani-safe epistemic opaqueness** (*Friedman 1922; Mantovani et al. NDSS 2020; Aghakhani et al. NDSS 2020*).
3. **Zero-execution Pickle abstract stack VM (Sleepy Pickle & PickleBall-inspired) + PyTorch ZIP + Safetensors + GGUF v2/v3** (*Kellass et al. ACM CCS 2025; Trail of Bits 2024*).
4. **3-window Magika-inspired JS-divergence Chameleon classifier + `HearthShell` LLM-polymorphic AST/PDG/PS fusion** (*Fratantonio et al. ICSE 2025; Jana & Shmatikov IEEE S&P 2012; Lin 1991*).
5. **Subjective Logic $(b,d,u,a)$ + Monotone Risk + Conformal Risk Control + `HearthMesh` `CueKind::DeepProbe` VoI Governor + Anti-Spoof 6-Question Plain-English UX** (*Jøsang 2016; Jøsang, Cho & Chen 2018; Incer et al. 2018; Vovk & Wang 2021; Angelopoulos et al. 2024; Howard 1966; Le Sueur & Heiser 2011; Reiter & Dale 2000; Sunshine et al. 2009*).

---

## 2. Ten Quantitative Primary KPIs & Hard Acceptance Gates

Every individual KPI MUST meet its gate; a high composite cannot hide a single failure.

| # | Metric Key | Name | Gate | Direction | Exact Definition |
| :-: | :--- | :--- | :---: | :---: | :--- |
| 1 | `der_pct` | Deep-Evasion Recall (`DER`) | `>= 98.0%` | Higher ↑ | Recall across bloated (`40–512 MiB`), sparse-hole, split-boundary, low-entropy Mantovani, repeating-key XOR (len 2–64), Pickle/Sleepy-Pickle/PyTorch-ZIP/Safetensors/GGUF SSTI, Python/PS/Bash LOTL & LLM-polymorphic probes. |
| 2 | `xor_btfr_pct` | Blind XOR + Benign-Twin FPR (`XOR_BTFR`) | `== 0.00%` | Lower ↓ | False positive rate across minimal-pair benign twins: x86 `.text` slices, compressed archives (zlib/gzip/lzma/zstd), sparse/zero files, benign scripts, clean dict `.pkl`, valid `.safetensors`, clean `.gguf`, and verified OS binaries. |
| 3 | `nat_acc_pct` | File-Nature Accuracy (`NAT_ACC`) | `>= 96.0%` | Higher ↑ | Macro accuracy across intact files (`>= 99.5%`) and 256 B header-stripped `.png`-spoofed Chameleon files (`>= 96.0%` macro across `elf_bin`/`shared_lib`, `script`, `config_text`, `archive_comp`, `media_font`, `ml_artifact`). |
| 4 | `loc_err_kib` | Streaming PELT + Anchor Error (`LOC_ERR`) | `<= 64.0 KiB` | Lower ↓ | Max localization error across `1 MiB–512 MiB` synthetic files, with peak Python heap `<= 32 MiB`, `mincore` clean-page eviction `>= 95%`, and `0` skipped split-boundary anchors. |
| 5 | `mono_viol` | Monotonicity Violations (`MONO`) | `== 0` | Lower ↓ | Count of adversarial padding / English prose / benign import / comment-stuffing mutations that decrease `risk_score_100` or Subjective Logic belief $b$. |
| 6 | `frr_pct` | False Reassurance Rate (`FRR`) | `== 0.00%` | Lower ↓ | Fraction of capped/time-budgeted/opaque high-entropy files returning `T0/0.0` "clean" OR containing any `FORBIDDEN_REASSURANCE_PHRASES` substring. |
| 7 | `diss_auc` | Dissonance Separation AUC (`DISS_SEP`) | `>= 0.99` | Higher ↑ | ROC AUC of Subjective Logic Dissonance separating verified `dpkg`/`rpm`/`pacman` OS binaries from unverified `/tmp` implants or tampered package binaries carrying identical static scores. |
| 8 | `voi_beep_pct` | VoI Battery & Wake Score (`VOI_BEEP`) | `>= 96.0%` | Higher ↑ | Composite of energy cut vs eager `M1` (`>= 8.0×`), Battery wake ceiling (`<= 21 wakes/min`), `100%` grey-zone threat escalation, `0.0 J/hr` idle cost, and `e-detector` early-exit savings. |
| 9 | `rq_uiinj_pct` | Plain-English & Anti-Spoof (`RQ_UIINJ`) | `>= 98.0%` | Higher ↑ | Composite of `FKGL <= 7.0`, `0.00` unexplained acronyms/100w, `6/6` questions complete, `100%` hostile ANSI/OSC/DCS/C1/BiDi/Pango/newline/ZWJ neutralization, and `< 250 ms` 256 KiB combining-mark ReDoS ceiling. |
| 10 | `zreg_parity_pct` | Zero Regression & Parity (`ZREG_PARITY`) | `== 100.0%` | Higher ↑ | `0` regressions on Session 3 (`scanner_v5`), Session 7 (`hearthmesh_v1`), Session 11 (`process_inspector_v1`), Python↔Rust schema/catalog parity (`CUE_DEEP_PROBE`, `energy_cost=4.50`, `token_cost=1.50`), and `gen_docs.py --check` `EXIT 0`. |

### Overall Composite Score (`overall_hpd_score_pct`, Gate: `>= 98.5%`)

$$\text{LOC\_score} = \text{clip}\!\left(100 \cdot \left(1 - \max(0, \text{loc\_err\_kib} - 64.0) / 512.0\right), 0, 100\right)$$

$$\text{MONO\_score} = \text{clip}(100 - 10 \cdot \text{mono\_viol}, 0, 100)$$

$$\text{Overall} = 0.16\,\text{DER} + 0.12\,(100-\text{XOR\_BTFR}) + 0.10\,\text{NAT\_ACC} + 0.08\,\text{LOC\_score} + 0.08\,\text{MONO\_score} + 0.08\,(100-\text{FRR}) + 0.08\,(\text{DISS\_AUC}\cdot 100) + 0.10\,\text{VOI\_BEEP} + 0.10\,\text{RQ\_UIINJ} + 0.10\,\text{ZREG\_PARITY}$$

---

## 3. Controlled Ablation Ladder (`M0` → `M6★`)

| Model | Description | Scientific Purpose |
| :--- | :--- | :--- |
| **`M0`** | Unmodified `HearthProbe Fast` (`hearthprobe.py`, `32 MiB` cap, 0th-order entropy, no ML parsers, no provenance, raw technical output) | Honest baseline (`S13_C0_BASELINE`, falsifies `H1`, `H2`) |
| **`M1`** | Eager unthrottled DeepProbe (escalates every event without VoI gating, ignores battery wake ceiling) | Falsifies eager scanning on laptops (`H3`) |
| **`M2`** | Proposal-draft `H6` baseline (0th-order/unverified IoC `>= 3.0` without plaintext printability gate + uncontextualized OS alerts) | Reproduces `H6`'s `2.5%` x86 `.text` XOR FP & `FRR` gap (`H4`) |
| **`M3`** | Stream A Standalone (`hearthprobe_deep_stream.py` + `hearthprobe_deep_rules.py`: sparse-skipping, PELT+Haar+e-detector, dual-gated XOR, PickleBall VM, JS-Div, Subjective Logic, 6-Q NLG) | Measures isolated gains of `H5`–`H8` |
| **`M4`** | Stream A + Stream B (`hearthprobe_deep.py`: `HearthShell` AST/PS/PDG/binary fusion + multi-distro anchored provenance + live `HearthProc`/`HearthMem` linkage) | Measures isolated gains of `H9` |
| **`M5`** | Full Integrated `HearthProbe Deep v1` (Streams A + B + C: `HearthMesh` `CueKind::DeepProbe`, Rust mirror, CLI, GTK 3 Zoom-0/1/2 UI, shipping registration) | Pre-Red-Team integrated system (`H10`, `H11`) |
| **`M6★`** | **Independent Red-Team-Hardened `HearthProbe Deep v1`** (`RC-*` closed structurally across Law 4/5/5b rounds) | Final candidate achieving **`UNCONDITIONAL ACCEPT`** |

---

## 4. Honest Scope (Scientific Law 7)
- All corpora and Red-Team probes use **100% synthetic benign fixtures** (RFC 2606 `*.example`, RFC 5737 TEST-NET IPs `198.51.100.x`/`203.0.113.x`/`192.0.2.x`, mock keys).
- Zero untrusted code executed on host or inside analyzers. Zero EICAR written to disk.
- Synthetic/adversarial KVM benchmarks do not guarantee 100% real-world wild malware detection; epistemic uncertainty $u$ and opt-in MicroVM escalation remain first-class design invariants.
