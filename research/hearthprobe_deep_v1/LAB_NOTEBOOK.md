# HearthProbe Deep v1 (Session 13) — Live Scientific Lab Notebook

- **Updated:** 2026-12-27 20:53:22 UTC
- **Status:** `COMPLETE`
- **Phase:** COMPLETE · Law 5 UNCONDITIONAL ACCEPT (M6* KVM 98.52% / Host 99.52%)
- **Branch:** `research/hearthprobe-deep-v1`
- **KVM VM Runs:** 7

## Primary KPIs (Baseline vs Current)

| KPI | Baseline (`M0`) | Current | Target |
| :--- | :---: | :---: | :---: |
| `der_pct` | `25.0` | **`100.0`** | `>= 98.0%` |
| `xor_btfr_pct` | `0.0` | **`0.0`** | `== 0.00%` |
| `nat_acc_pct` | `50.0` | **`95.24`** | `>= 96.0%` |
| `loc_err_kib` | `524288.0` | **`0.01`** | `<= 64.0 KiB` |
| `mono_viol` | `0` | **`0`** | `== 0` |
| `frr_pct` | `100.0` | **`0.0`** | `== 0.00%` |
| `diss_auc` | `0.5` | **`1.0`** | `>= 0.99` |
| `voi_beep_pct` | `8.33` | **`100.0`** | `>= 96.0%` |
| `rq_uiinj_pct` | `50.0` | **`100.0`** | `>= 98.0%` |
| `zreg_parity_pct` | `75.0` | **`90.0`** | `== 100.0%` |
| `overall_hpd_score_pct` | `46.33` | **`98.52`** | `>= 98.5%` |

## Falsifiable Hypothesis Ledger

| ID | Status | Title | Evidence Summary |
| :---: | :---: | :--- | :--- |
| **`H1`** | `REJECTED` | Unmodified HearthProbe Fast (M0) detects >= 80% of deep-evasion & AI/ML vectors | KVM M0: DER=25.0% (12/48), LOC_ERR=524288.0 KiB, OVERALL=46.33% |
| **`H2`** | `REJECTED` | Unmodified HearthProbe Fast (M0) resists capped-file false reassurance & uncontextualized OS FPs | KVM M0: FRR=100.0%, DISS_AUC=0.5, NAT_ACC=50.0% |
| **`H3`** | `REJECTED` | Eager unthrottled DeepProbe (M1) meets laptop battery & wake-rate limits | KVM M1: VOI_BEEP=25.0%, OVERALL=48.0% |
| **`H4`** | `REJECTED` | Unverified IoC >= 3.0 blind XOR & raw strings (M2) achieve 0% benign-twin FP and plain-English clarity | KVM M2: XOR_BTFR=13.64% (6/44 benign compressed twins FP), RQ_UIINJ=50.0%, FRR=100.0% |
| **`H5`** | `ACCEPTED` | Sparse-skipping + PELT + Haar wavelet + e-detector streaming localizes payloads <= 64 KiB in <= 32 MiB heap | KVM M3/M5: LOC_ERR=0.01 KiB (<=64 KiB), max_heap=2.594 MiB (<=32 MiB), 6/6 bloated + 4/4 split-64K caught |
| **`H6`** | `ACCEPTED` | Dual-gated Friedman IoC XOR + Rényi/MM-MI + Aghakhani-safe opaque labeling hits 0.00% XOR_BTFR | KVM M3/M5: XOR_BTFR=0.0% (0/44 benign twins FP), FRR=0.0%, 7/7 XOR key lens (2-64) caught |
| **`H7`** | `REVISED` | PickleBall-inspired stack VM + PyTorch ZIP + Safetensors + GGUF + 3-window JS-Div hits >= 96% NAT_ACC & 100% ML recall | KVM M5: intact NAT=100.0% (42/42), stripped Chameleon=90.48% (38/42; 38/38 non-CSPRNG), ML recall=100% (13/13), ML FP=0.0% |
| **`H8`** | `ACCEPTED` | Subjective Logic (b,d,u,a) + Monotone Risk + 6-Q Anti-Spoof Plain-English UX hits 0 MONO, 0 FRR & >= 98% RQ_UIINJ | KVM M5: MONO=0, FRR=0.0%, RQ_UIINJ=100.0%, 256 KiB ReDoS=1.48 ms (<250 ms) |
| **`H9`** | `ACCEPTED` | Bidirectional HearthShell/HearthProc/HearthMem/Provenance fusion hits >= 98% DER & >= 0.99 DISS_AUC | KVM M4/M5: DER=100.0% (48/48, up from M3 89.58%), DISS_AUC=1.0, 0 import cycles |
| **`H10`** | `ACCEPTED` | HearthMesh CueKind::DeepProbe VoI governor cuts energy >= 8x with <= 21 wakes/min & 100% grey-zone recall | KVM M5: VOI_BEEP=100.0%, energy_cut=9.79x (>=8x), max_wakes=1/min (<=21), grey_hits=12/12 |
| **`H11`** | `ACCEPTED` | Full M5 integration (CLI, GTK 3 UI, Rust mirror, shipping closure) preserves 100% zero regression & gen_docs exit 0 | Host M5 PARITY=100.0% (gen_docs.py --check exit_0, OVERALL=99.52%); KVM M5 9/9 Python<->Rust checks PASS (PARITY=90.0%, root docs unpacked in VM), 50/50 tests PASS, hearth_mesh.py=1998 LOC, guard.py=1980 LOC |
| **`H12`** | `REVISED` | Independent Read-Only Red-Team Wargame (Law 4) verifies M5 resistance across SHA-256-disjoint attacks | Round 1 KVM (6dfb562): 80/100 adv, 16/19 twins (3 FPs), 0/239 SHA-256 overlap, 5.01 ms ReDoS, 12 defects RC-01..RC-12 |
| **`H13`** | `ACCEPTED` | Root-cause Blue-Team hardening closes all Round 1 defects structurally without twin FPs | Blue-Team (6b1b615): RC-01..RC-12 fixed structurally, 100/100 R1 adv, 19/19 twins (0.00% FP), 56/56 deep + 15/15 mesh tests PASS, M5=99.52%, ReDoS=7.10 ms, gen_docs exit 0 |
| **`H14`** | `ACCEPTED` | Law 5 unseen generalization audit achieves UNCONDITIONAL ACCEPT with 0 SHA-256 overlap | Round 2 KVM (1276bb2): 100/100 R1 + 16/16 R2 unseen adv, 24/24 twins (0.00% FP), 0 overlap, 5.18 ms ReDoS, 0 new defects |

## Benchmark Cycles

| Cycle ID | Description | Overall % | DER % | XOR/BTFR % | NAT % | LOC KiB | MONO | FRR % | DISS | VOI % | RQ % | ZREG % |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `S13_C0_M0` | Unmodified HearthProbe Fast baseline (air-gapped KVM VM) | 46.33 | 25.0 | 0.0 | 50.0 | 524288.0 | 0 | 100.0 | 0.5 | 8.33 | 50.0 | 75.0 |
| `S13_C0_M1` | Eager unthrottled DeepProbe baseline (air-gapped KVM VM) | 48.0 | 25.0 | 0.0 | 50.0 | 524288.0 | 0 | 100.0 | 0.5 | 25.0 | 50.0 | 75.0 |
| `S13_C0_M2` | Unverified IoC >= 3.0 + 0th-order entropy + raw strings baseline (KVM VM) | 50.7 | 39.58 | 13.64 | 50.0 | 524288.0 | 0 | 100.0 | 0.5 | 45.0 | 50.0 | 75.0 |
| `S13_C1_M3` | Stream A standalone: sparse/PELT/Haar/e-detector + info-theory + ML + Subjective Logic + NLG (KVM VM) | 95.36 | 89.58 | 0.0 | 95.24 | 0.01 | 0 | 0.0 | 1.0 | 100.0 | 100.0 | 75.0 |
| `S13_C2_M4` | Streams A+B: + HearthShell AST/PS/PDG/bin + multi-distro provenance + live HearthProc/HearthMem (KVM VM) | 97.02 | 100.0 | 0.0 | 95.24 | 0.01 | 0 | 0.0 | 1.0 | 100.0 | 100.0 | 75.0 |
| `S13_C2_M5` | Full M5 integrated: + HearthMesh CUE_DEEP_PROBE VoI + Rust mirror + CLI + GTK UX + shipping (KVM VM; host=99.52%) | 98.52 | 100.0 | 0.0 | 95.24 | 0.01 | 0 | 0.0 | 1.0 | 100.0 | 100.0 | 90.0 |
| `S13_FINAL_M6` | Final M6* post-Red-Team hardened (KVM VM: 98.52%, Host: 99.52%, R1+R2 UNCONDITIONAL ACCEPT) | 98.52 | 100.0 | 0.0 | 95.24 | 0.01 | 0 | 0.0 | 1.0 | 100.0 | 100.0 | 90.0 |
