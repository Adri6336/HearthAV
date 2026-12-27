# HearthProbe Deep v1 (Session 13) — Live Scientific Lab Notebook

- **Updated:** 2026-12-27 20:24:09 UTC
- **Status:** `RUNNING`
- **Phase:** Phase 2 · Parallel Streams A, B & C Implementation
- **Branch:** `research/hearthprobe-deep-v1`
- **KVM VM Runs:** 3

## Primary KPIs (Baseline vs Current)

| KPI | Baseline (`M0`) | Current | Target |
| :--- | :---: | :---: | :---: |
| `der_pct` | `25.0` | **`25.0`** | `>= 98.0%` |
| `xor_btfr_pct` | `0.0` | **`0.0`** | `== 0.00%` |
| `nat_acc_pct` | `50.0` | **`50.0`** | `>= 96.0%` |
| `loc_err_kib` | `524288.0` | **`524288.0`** | `<= 64.0 KiB` |
| `mono_viol` | `0` | **`0`** | `== 0` |
| `frr_pct` | `100.0` | **`100.0`** | `== 0.00%` |
| `diss_auc` | `0.5` | **`0.5`** | `>= 0.99` |
| `voi_beep_pct` | `8.33` | **`8.33`** | `>= 96.0%` |
| `rq_uiinj_pct` | `50.0` | **`50.0`** | `>= 98.0%` |
| `zreg_parity_pct` | `75.0` | **`75.0`** | `== 100.0%` |
| `overall_hpd_score_pct` | `46.33` | **`46.33`** | `>= 98.5%` |

## Falsifiable Hypothesis Ledger

| ID | Status | Title | Evidence Summary |
| :---: | :---: | :--- | :--- |
| **`H1`** | `REJECTED` | Unmodified HearthProbe Fast (M0) detects >= 80% of deep-evasion & AI/ML vectors | KVM M0: DER=25.0% (12/48), LOC_ERR=524288.0 KiB, OVERALL=46.33% |
| **`H2`** | `REJECTED` | Unmodified HearthProbe Fast (M0) resists capped-file false reassurance & uncontextualized OS FPs | KVM M0: FRR=100.0%, DISS_AUC=0.5, NAT_ACC=50.0% |
| **`H3`** | `REJECTED` | Eager unthrottled DeepProbe (M1) meets laptop battery & wake-rate limits | KVM M1: VOI_BEEP=25.0%, OVERALL=48.0% |
| **`H4`** | `REJECTED` | Unverified IoC >= 3.0 blind XOR & raw strings (M2) achieve 0% benign-twin FP and plain-English clarity | KVM M2: XOR_BTFR=13.64% (6/44 benign compressed twins FP), RQ_UIINJ=50.0%, FRR=100.0% |
| **`H5`** | `PROPOSED` | Sparse-skipping + PELT + Haar wavelet + e-detector streaming localizes payloads <= 64 KiB in <= 32 MiB heap |  |
| **`H6`** | `PROPOSED` | Dual-gated Friedman IoC XOR + Rényi/MM-MI + Aghakhani-safe opaque labeling hits 0.00% XOR_BTFR |  |
| **`H7`** | `PROPOSED` | PickleBall-inspired stack VM + PyTorch ZIP + Safetensors + GGUF + 3-window JS-Div hits >= 96% NAT_ACC & 100% ML recall |  |
| **`H8`** | `PROPOSED` | Subjective Logic (b,d,u,a) + Monotone Risk + 6-Q Anti-Spoof Plain-English UX hits 0 MONO, 0 FRR & >= 98% RQ_UIINJ |  |
| **`H9`** | `PROPOSED` | Bidirectional HearthShell/HearthProc/HearthMem/Provenance fusion hits >= 98% DER & >= 0.99 DISS_AUC |  |
| **`H10`** | `PROPOSED` | HearthMesh CueKind::DeepProbe VoI governor cuts energy >= 8x with <= 21 wakes/min & 100% grey-zone recall |  |
| **`H11`** | `PROPOSED` | Full M5 integration (CLI, GTK 3 UI, Rust mirror, shipping closure) preserves 100% zero regression & gen_docs exit 0 |  |
| **`H12`** | `PROPOSED` | Independent Read-Only Red-Team Wargame (Law 4) verifies M5 resistance across SHA-256-disjoint attacks |  |
| **`H13`** | `PROPOSED` | Root-cause Blue-Team hardening closes all Round 1 defects structurally without twin FPs |  |
| **`H14`** | `PROPOSED` | Law 5 unseen generalization audit achieves UNCONDITIONAL ACCEPT with 0 SHA-256 overlap |  |

## Benchmark Cycles

| Cycle ID | Description | Overall % | DER % | XOR/BTFR % | NAT % | LOC KiB | MONO | FRR % | DISS | VOI % | RQ % | ZREG % |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `S13_C0_M0` | Unmodified HearthProbe Fast baseline (air-gapped KVM VM) | 46.33 | 25.0 | 0.0 | 50.0 | 524288.0 | 0 | 100.0 | 0.5 | 8.33 | 50.0 | 75.0 |
| `S13_C0_M1` | Eager unthrottled DeepProbe baseline (air-gapped KVM VM) | 48.0 | 25.0 | 0.0 | 50.0 | 524288.0 | 0 | 100.0 | 0.5 | 25.0 | 50.0 | 75.0 |
| `S13_C0_M2` | Unverified IoC >= 3.0 + 0th-order entropy + raw strings baseline (KVM VM) | 50.7 | 39.58 | 13.64 | 50.0 | 524288.0 | 0 | 100.0 | 0.5 | 45.0 | 50.0 | 75.0 |
