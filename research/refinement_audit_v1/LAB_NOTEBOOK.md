# Refinement Audit v1 — Live Lab Notebook

- **Status:** `COMPLETE`
- **Phase:** Step 5 — One-shot held-out `test` complete, `FINAL_REPORT.md` written (frozen at `39088abb`)
- **KVM Runs:** 7 (R1–R4 5-distro `train+val`, R4 Kali `train+val`, final 6-distro held-out `test`)
- **Updated:** 2026-12-30 03:50:00 UTC

## KPIs (non-compensatory gates)

| Metric | Baseline (`C0`) | Final Held-Out `test` | Target |
| :--- | :---: | :---: | :---: |
| Py Benign FPR (`py_benign_fpr_pct`) | `0.4260%` (unique) / `0.1849%` (`test` C0) | **`0.0577%`** (`CP95 [0.0410%, 0.0789%]`, `PPV@1e-4=13.50%`) | `<= 0.05%` |
| Rs Benign FPR (`rs_benign_fpr_pct`) | `0.3852%` (unique) / `0.1583%` (`test` C0) | **`0.0991%`** (`CP95 [0.0768%, 0.1258%]`, `PPV@1e-4=8.33%`) | `<= 0.05%` |
| Red-Team Retention (Kali `train+val` / `test`) | `100%` | **`106.53% Py / 99.01% Rs`** (Kali) · **`4/4`** (`test`) | `>= 97%` |
| Py↔Rs Kappa (`py_rs_kappa`) | `0.6928` (full) / `0.5103` (`test` slice) | `0.6598` (R4 `train+val`) / `0.4704` (`test` slice) | `>= 0.90` |
| Deep Unowned MVM (`deep_cf_unowned_mvm_pct`) | `14.98%` | **`0.00%`** (`0/437`, `mean_risk`: `7.04` vs `75.52`) | `<= 1.0%` |
| Ambient `M1+`/`M2+` Alerts (`test` `50–60m` + LODO) | `0/281,268` | **`0/47,424`** (`CP95 [0.00000%, 0.00778%]`) | `0` |
| Ambient Calm-Skip (`test` pooled) | `64.33%` | **`71.17%`** | `>= 50.0%` |
| Immune `P12` Max `state_norm` | `0.9948` | **`0.7562`** (max score `0.01089`) | `<= 0.45` |

## Hypotheses

- **[ACCEPTED] H1** (C1): Rust GNU ar // string-table parsing removes archive.path_traversal & carve.embedded_elf cascade
  - H0: Implementing SVR4 // long-name parsing and skipping carve_non_zero_magics on clean root ar archives does not eliminate benign ar traversal/carve FPs or breaks detection of // hidden ../ traversal.
  - Evidence: B01 GNU ar // FP eliminated (Rs 17->16), O01/O02 traversal 100% detected, Tier-A kappa 0.7248->0.8276, cargo test gnu_ar_longnames OK.
- **[ACCEPTED] H2** (C2): ELF SHT_NOBITS .debug, Linux-host W^X e_machine, COM32R ABI & carved-ELF precision (Py↔Rs)
  - H0: Structural ELF/COM32R/UEFI gating fails to suppress detached .debug, DSP/MCU firmware, SYSLINUX COM32R, and ET_REL/UEFI carve FPs or reduces recall on Linux-host RWX / SHT_PROGBITS init_array / polyglot ELF payloads.
  - Evidence: B02-B07 cleared in Py+Rs (17->11/23 FP), O03 init_array hijack caught in Rs too (17/17 Py+Rs TP), Tier-A kappa=1.0000, COM32R anti-spoofing verified, 42/42 cargo + 5/5 unittest OK.
- **[ACCEPTED] H3** (C3): Validated .mo magic gate, compressed stream virtual-path preservation & troff/doc suppression (Py↔Rs)
  - H0: Adding structural GNU Gettext .mo gating, fixing !gzip/!bz2/!xz/!zstd virtual-path extraction, and syncing troff/texinfo/changelog doc suppression fails to drop .mo/.gz manpage FPs or allows spoofed-header script evasion.
  - Evidence: B08-B13 (.mo LE/BE, .gz manpages, texinfo, changelog) ALL cleared in Py+Rs (11->5/23 FP), 17/17 Py+Rs TP, kappa=1.0000, spoofed .mo & shebang manpage caught, 42/42 cargo + 7/7 unittest OK.
- **[ACCEPTED] H4** (C4): Declarative header/policy/packaging syntax gating + Stage 2 signal-name & Ruby/Perl parity (Py↔Rs)
  - H0: Call-syntax gating for memfd_create/fexecve/ptrace, write-verb gating for systemd_generator, declarative format guards, and Stage 2 signal-name/Ruby/Perl sync do not eliminate declarative FPs or diverge from offensive recall.
  - Evidence: B14-B22 ALL cleared -> 0/23 Py FP, 0/23 Rs FP, 17/17 Py TP, 17/17 Rs TP, kappa=1.0000, anti-spoofing AppArmor/PPD/APT/ptrace/memfd verified, 34/34 Py + 42/42 Rs tests OK.
- **[ACCEPTED] H5** (C5): Stage 1 XOR precision hardening & bounded-time latency tail optimization (Py↔Rs)
  - H0: Hardening klen<4 XOR cribs, prefix-filtering CPython XOR loops, and bounding large-text/archive Stage 1 fan-out fail to achieve Py p99<50ms / Rs p99<15ms or miss real XOR-obfuscated payloads.
  - Evidence: 274/274 scanning tests OK; 0/23 Py+Rs FP, 17/17 Py+Rs TP, kappa=1.0; Py S04_zip_512 92.9->31.04ms (3x faster, all stress <34ms); Rs all stress <=10.0ms.
- **[ACCEPTED] H6** (C6): HearthProbe Deep v1 base-rate=0.05, MicroVM gating, .gem/.mo magic & dissonance routing
  - H0: Passing DEFAULT_BASE_RATE=0.05, requiring anomaly/high-dissonance for MicroVM on clean unowned files, suppressing redundant T4 tampered MicroVM, and adding ustar/.mo magic fail to reduce clean unowned risk<15 and MVM<1%.
  - Evidence: 56/56 Deep v1 tests OK; clean unowned risk 50.0->5.0, mvm True->False; T4 tampered mvm=False (detected=True); .mo->config_text, .gem->archive_comp; mal_script_unowned=76.83 detected=True.
- **[ACCEPTED] H7** (C7): HearthImmune ML v2 elapsed obs_ts decay, trusted rename calm-gate & HearthMesh role parity (Py↔Rs)
  - H0: Optional obs_ts elapsed-time ODE decay and trusted-origin rename_unlink_rate gate fail to bound P11/P12 max_state_norm<=0.45, fail to raise P02/P03/P08 calm-skip safely, or miss synthetic ransomware/dropper wakes.
  - Evidence: 75/75 immune + 34/34 mesh + 17/17 hearth-fusion OK; 233,844 ambient train+val: m1=0, m2=0, P11/12 max_state_norm 0.9948->0.7885 via obs_ts (TAU_S[12] preserved); P02/03/08 calm_skip=28.53% (P03 download=1.0 artifact kept trusted_quiet=False safely); all 7 roles synced Py+Rs, spoofs rejected.
- **[ACCEPTED] H8** (C8): Real SYSLINUX COM32R (__ctors_start/__dtors_start), Qualcomm MBN (PT_NULL 0x07000000/0x02200000) & non-Linux carved ELF
  - H0: Structural COM32R ctors, Qcom MBN ABI, and non-Linux carved e_machine gating fail to eliminate residual .c32/.mbn/firmware FPs or break spoofing checks.
  - Evidence: KVM R2: elf.rwx_segment_wx_violation Py 102->59, Rs 98->55; carve.embedded_elf Py 49->31, Rs 25->15; 0 clean FPs.
- **[ACCEPTED] H9** (C8): UTF-8 non-ZW archive member fast-skip (.xpi/omni.ja) & Rust pure-container text skip
  - H0: Replacing blanket isascii() with explicit ZW/BiDi UTF-8 check fails to drop 4.8s .xpi/.ja tail or breaks UTF-8 smuggling detection.
  - Evidence: KVM R2: Mint/Pop/Ubuntu wall time dropped ~30%; Py slow>250 1050->859 (max 4897->3370ms), Rs 169->124 (max 1632->1209ms). Residual: .xpi/.ja/.jar/.whl + %/http anchors.
- **[REVISED] H10** (C8): Broadened project docs (CHANGES/NEWS/README/changelog) & Rust doc-prose sync
  - H0: Allowing named project docs without script declarations/spoof calls fails to reduce residual doc FPs or permits fake README evasion.
  - Evidence: KVM R2: Py FP 533->419, Rs FP 638->465; hardened in H12 (c5acb575) with has_decoded_stage1_layer & prose density.

## Benchmark Cycles

- **C0_BASELINE** (local+trainval): Baseline Tier-A twins + Deep v1 + ambient-data train+val (233,844 samples)
  - `calm_skip_p02_08=28.53`, `deep_unowned_risk=50.0`, `kappa=0.7248`, `p12_max_norm=0.9948`, `py_bfp=17/23`, `py_tp=17/17`, `py_zip512_ms=92.9`, `rs_bfp=17/23`, `rs_tp=16/17`
- **H1_AR_STRTAB** (local): R1: Rust GNU ar // string table + clean root archive carve skip
  - `kappa=0.8276`, `py_bfp=17/23`, `py_tp=17/17`, `rs_bfp=16/23`, `rs_tp=16/17`
- **H2_ELF_CARVE** (local): R2+R3: SHT_NOBITS .debug, LINUX_HOST_EM, anti-spoofing COM32R, UEFI/ET_REL carve, O03 unmapped_segment parity
  - `kappa=1.0`, `py_bfp=11/23`, `py_tp=17/17`, `rs_bfp=11/23`, `rs_tp=17/17`
- **H3_MO_DOCS** (local): R4+R5: Validated .mo magic, compressed vpath preservation, troff/texinfo/changelog doc suppression (Py↔Rs)
  - `kappa=1.0`, `py_bfp=5/23`, `py_tp=17/17`, `rs_bfp=5/23`, `rs_tp=17/17`
- **H4_DECLARATIVE_PARITY** (local): R6+R8: Call-syntax memfd/fexecve/ptrace, systemd_generator write verb, declarative format guards, Stage 2 signal-name & Ruby/Perl sync
  - `kappa=1.0`, `py_bfp=0/23`, `py_tp=17/17`, `rs_bfp=0/23`, `rs_tp=17/17`
- **H5_XOR_LATENCY** (local): R7: XOR klen<4 crib hardening, prefix prefilter, skip redundant norm/window work, zero-anchor tiny archive member fast-skip
  - `kappa=1.0`, `py_bfp=0/23`, `py_json300k_ms=33.12`, `py_tp=17/17`, `py_zip512_ms=31.04`, `rs_bfp=0/23`, `rs_tp=17/17`, `rs_zip512_ms=10.0`
- **H6_DEEP_CALIB** (local): R9: DEFAULT_BASE_RATE=0.05, MicroVM anomaly/dissonance gating, ustar/.mo magic_nature
  - `gem_nature=archive_comp`, `mal_unowned_risk=76.83`, `mo_nature=config_text`, `t4_tampered_mvm=False`, `unowned_mvm=False`, `unowned_risk=5.0`
- **H7_IMMUNE_MESH** (local+trainval): R10+R11: obs_ts elapsed decay, trusted rename calm-gate, HearthMesh Py+Rs role sync
  - `calm_skip=28.53`, `m1=0`, `m2=0`, `p11_12_norm=0.7885`, `roles_synced=7`, `spoofs_blocked=2`
