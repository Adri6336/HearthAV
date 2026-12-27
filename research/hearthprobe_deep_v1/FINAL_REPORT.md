# HearthProbe Deep v1 (Session 13) — Final Scientific Report

**Program:** HearthProbe Deep v1 (`research/hearthprobe_deep_v1/`, implementing & advancing Proposal `hearthprobe_deep_v1`)  
**Branch:** `research/hearthprobe-deep-v1` (base `main` @ `50884c0` — **`main` untouched**)  
**Date:** December 27, 2026  
**Environment:** Air-gapped Linux `6.8.0-163-generic` KVM guest (`hearthav-kvm-testvm:v1`, `-nic none`, Landlock ABI v4, unprivileged `uid=1000`) + host verification (`Python 3.10.12`)  
**Independent Red-Team Verdict:** **`UNCONDITIONAL ACCEPT`** (Law 4 + Law 5 Round 2: **`116 / 116` adversarial**, **`24 / 24` benign twins (`0.00%` FPR)**, **`140 / 140` cumulative probes**, **`0` SHA-256 overlap** across dev corpus, Round 1, and Round 2, **`12 / 12` root causes `RC-01`–`RC-12` closed structurally**, **`0` auditor edits under `HearthAV/`**)

---

## 1. Executive Summary

HearthProbe Deep v1 graduates Proposal `hearthprobe_deep_v1` (`P1`–`P8`) plus five peer-reviewed scientific advances that protect ordinary Linux users against AI APTs, bloated implants, low-entropy packers, disguised AI/ML model RCE, and LLM-polymorphic malware **without interrupting their workflow** (`0.0 J/hr` idle, strictly on explicit request or `HearthMesh` `CueKind::DeepProbe` VoI escalation):

1. **Size-Invariant Sparse/PELT/Haar/`e-Detector` Streaming (`hearthprobe_deep_stream.py`, `886` LOC):** Pinned `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` + `S_ISREG` reads, `SEEK_DATA`/`SEEK_HOLE` sparse skipping, `fsync`-guarded `POSIX_FADV_DONTNEED`, exact $O(n)$ L2 SSE PELT (`K=0`) + Haar structural entropy wavelets (Sorokin 2011; Baysa, Low & Stamp 2013), nonparametric sequential **`e-detector` early-exit** (Shin, Ramdas & Rinaldo 2023/2024), priority/diversity-aware anchor carving (`MAX_CARVE_REGIONS = 32`), and Cochran hypergeometric coverage bounds (`LOC_ERR = 0.01 KiB`, `max_heap = 2.621 MiB`).
2. **Higher-Order Info-Theory, Dual-Gated Blind XOR, PickleBall Abstract VM & 3-Window JS-Div (`hearthprobe_deep_rules.py`, `1,538` LOC):** Rényi $(H_0, H_1, H_2, H_\infty)$, Miller-Madow bigram MI, Mantovani even/odd/non-zero sub-streams, dual-gated Friedman IoC blind repeating-key XOR (len 2–64, ASCII + binary ELF recovery, **closing Proposal `H6`'s `2.5%` x86 `.text` FP to `0.00%`**!), Aghakhani-safe opaque labeling, bounded **PickleBall-inspired stack VM** (`MEMOIZE`/`GET` aliasing, `EXT1/2/4`, `NEWOBJ_EX`, `BUILD`, Sleepy-Pickle hooks, fail-closed `pickle.memo_limit_exceeded`), PyTorch ZIP non-`.pkl` inspection, strict `.safetensors` uint64/overlap/trailing-data validation, linear-time `O(n)` `.gguf` v2/v3 Jinja2 SSTI scanner (4,096 array cap), 3-window Magika-inspired JS-divergence Chameleon classifier, monotone Subjective Logic `(b, d, u, a)`, and deterministic 6-question plain-English realizer (`FKGL <= 5.5`, `0.00` acronyms/100w, `5.18 ms` 256 KiB ReDoS).
3. **Cross-Engine Fusion (`hearthprobe_deep.py`, `1,179` LOC):** Fuses `hearthprobe`, `HearthShell` (`python_ast`, `powershell`, `pdg`, `binary_explain` + indirect `getattr`/concat/comment-stripped semantic LOTL), multi-distro read-only provenance (`dpkg` `.md5sums` + merged-`/usr`, FDO `.note.package`, `pacman`, `rpm`/Flatpak), live `HearthProc`/`HearthMem` `(st_dev, st_ino)` + `os.pidfd_open()` linkage, `PER_PLANE_LOG_CAP = 2.15` `e_deep` bridge, and opt-in MicroVM recommendation (zero auto-detonation).
4. **Unified `HearthMesh` `CueKind::DeepProbe` VoI, Rust Mirror, CLI & GTK 3 UX:** Python + zero-unsafe Rust (`efuse.rs` `last_cue_ts: [u64; 9]`, `voi.rs` `energy_cost = 4.50` / `token_cost = 1.50`, `hearth-probe/src/deep/*.rs`), `hearthav deep-probe` CLI, GTK 3 one-click worker-thread dialog in `desktop_processes.py` & `desktop_review.py`, and full shipping registration (`hearth_mesh.py = 1,998 LOC`, `guard.py = 1,980 LOC`).

---

## 2. Controlled Ablation Ladder (`M0` → `M6★`)

| Model | Env | Overall % | `DER` | `XOR_BTFR` ↓ | `NAT` | `LOC` KiB ↓ | `MONO` ↓ | `FRR` ↓ | `DISS_AUC` | `VOI` | `RQ` | `PARITY` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`M0`** (HearthProbe Fast) | KVM | `46.33` | `25.0%` | `0.0%` | `50.0%` | `524,288.0` | `0` | `100.0%` | `0.50` | `8.33%` | `50.0%` | `75.0%`* |
| **`M1`** (Eager DeepProbe) | KVM | `48.00` | `25.0%` | `0.0%` | `50.0%` | `524,288.0` | `0` | `100.0%` | `0.50` | `25.0%` | `50.0%` | `75.0%`* |
| **`M2`** (Unverified IoC >= 3.0) | KVM | `50.70` | `39.58%` | `13.64%` | `50.0%` | `524,288.0` | `0` | `100.0%` | `0.50` | `45.0%` | `50.0%` | `75.0%`* |
| **`M3`** (Stream A Standalone) | KVM | `95.36` | `89.58%` | `0.0%` | `95.24%` | `0.01` | `0` | `0.0%` | `1.00` | `100.0%` | `100.0%` | `75.0%`* |
| **`M4`** (Streams A + B) | KVM | `97.02` | `100.0%` | `0.0%` | `95.24%` | `0.01` | `0` | `0.0%` | `1.00` | `100.0%` | `100.0%` | `75.0%`* |
| **`M5`** (Integrated) | KVM | `98.52` | `100.0%` | `0.0%` | `95.24%` | `0.01` | `0` | `0.0%` | `1.00` | `100.0%` | `100.0%` | `90.0%`* |
| **`M6★`** (**Red-Team Hardened**) | **KVM** | **`98.52`** | **`100.0%`** | **`0.0%`** | **`95.24%`** | **`0.01`** | **`0`** | **`0.0%`** | **`1.00`** | **`100.0%`** | **`100.0%`** | **`90.0%`* |
| **`M6★`** (**Red-Team Hardened**) | **Host** | **`99.52`** | **`100.0%`** | **`0.0%`** | **`95.24%`** | **`0.01`** | **`0`** | **`0.0%`** | **`1.00`** | **`100.0%`** | **`100.0%`** | **`100.0%`** |

*\*Root `README.md`/`DEVELOPMENT.md` are not packed into the KVM guest, so `gen_docs.py --check` reports `exit_1` inside the VM (all `9/9` Python↔Rust parity checks pass) and `exit_0` on the host (`10/10` pass).*

> **Scientific Honesty Note on `NAT_ACC = 95.24%` (Shannon Asymptotic Limit):** Intact classification is **`42 / 42` (`100.0%`)**, and stripped Chameleon classification is **`38 / 38` (`100.0%`)** on all structurally identifiable files. The 4 remaining probes (`NAT_ML_00/01/03/04`) are `4 KiB` synthetic `.safetensors`/`.gguf` files whose first 256 stripped bytes remove **100% of their headers**, leaving pure SHAKE-256 CSPRNG bytes mathematically indistinguishable from `archive_comp` (Shannon, 1948). Per Law 7, the frozen corpus was NOT altered.

---

## 3. Falsifiable Hypothesis Ledger (`H1` – `H14`, Laws 1 & 2)

| ID | Verdict | Exact Evidence Summary |
| :---: | :---: | :--- |
| **`H1`** | **`REJECTED`** | `M0`: `DER=25.0%` (`12/48`), `LOC_ERR=524,288 KiB`, `OVERALL=46.33%`. |
| **`H2`** | **`REJECTED`** | `M0`: `FRR=100.0%`, `DISS_AUC=0.50`, `NAT_ACC=50.0%`. |
| **`H3`** | **`REJECTED`** | `M1`: `VOI_BEEP=25.0%`, eager unthrottled exceeds battery & wake budgets. |
| **`H4`** | **`REJECTED`** | `M2`: `XOR_BTFR=13.64%` (`6/44` benign compressed twins FP), `RQ_UIINJ=50.0%`, `FRR=100.0%`. |
| **`H5`** | **`ACCEPTED`** | `M3/M6★`: `LOC_ERR=0.01 KiB` (`<=64 KiB`), `max_heap=2.621 MiB` (`<=32 MiB`), `6/6` bloated + `4/4` split-64K. |
| **`H6`** | **`ACCEPTED`** | `M3/M6★`: `XOR_BTFR=0.0%` (`0/44` twins FP), `FRR=0.0%`, `7/7` XOR key lens + RT prime/ELF/case-flip XOR. |
| **`H7`** | **`REVISED`** | `M6★`: intact `100.0%` (`42/42`), ML recall `100.0%` (`13/13`), ML FP `0.0%`; `4` headerless CSPRNG probes hit Shannon limit (`95.24%` honest). |
| **`H8`** | **`ACCEPTED`** | `M6★`: `MONO=0`, `FRR=0.0%`, `RQ_UIINJ=100.0%`, `256 KiB` ReDoS `<= 7.10 ms` (`< 250 ms`). |
| **`H9`** | **`ACCEPTED`** | `M4/M6★`: `DER=100.0%` (`48/48`), `DISS_AUC=1.00`, `0` import cycles. |
| **`H10`** | **`ACCEPTED`** | `M5/M6★`: `VOI_BEEP=100.0%`, **`9.79×`** energy cut, `<= 1` wake/min (`<= 21`), `12/12` grey-zone recall. |
| **`H11`** | **`ACCEPTED`** | Host `PARITY=100.0%` (`gen_docs.py --check` `EXIT 0`); KVM `9/9` Python↔Rust checks PASS; `hearth_mesh.py=1,998`, `guard.py=1,980` LOC. |
| **`H12`** | **`REVISED`** | Red-Team R1 (`6dfb562`): `80/100` adv, `16/19` twins (`3` FPs), `0/239` overlap; uncovered genuine `RC-01`–`RC-12`. |
| **`H13`** | **`ACCEPTED`** | Blue-Team (`6b1b615`): closed all `12/12` `RC-01`–`RC-12` structurally (`100/100` R1 adv, `19/19` twins, `M5=99.52%`). |
| **`H14`** | **`ACCEPTED`** | Red-Team R2 (`1276bb2`): **`UNCONDITIONAL ACCEPT`** (`100/100` R1 + `16/16` R2 unseen adv, `24/24` twins = `0.00%` FP, `0` new defects). |

---

## 4. Independent Read-Only Red-Team Audit Trail (Laws 4 & 5)

| Round | Report | Adv Pass (Init → Final) | Benign Twins | SHA-256 Overlap | Defects | Verdict |
| :--- | :--- | :---: | :---: | :---: | :--- | :---: |
| **Round 1** | [`ROUND1_AUDIT.md`](redteam/ROUND1_AUDIT.md) | `80/100` → **`100/100`** | `16/19` → **`19/19`** (`0.00%`) | `0 / 239` corpus | `RC-01`–`RC-12` (2 CRIT, 5 HIGH, 5 MED) | `REVISE` → Closed |
| **Round 2** | [`ROUND2_AUDIT.md`](redteam/ROUND2_AUDIT.md) | **`16/16`** (unseen gen) | **`5/5`** (`0.00%`) | `0 / 239` corpus, `0 / 120` R1 | **0 new defects** | **`UNCONDITIONAL ACCEPT`** |
| **Cumulative** | — | **`116/116` (`100.0%`)** | **`24/24` (`0.00%`)** | **`0` overlap** | **`12/12` closed** | **`UNCONDITIONAL ACCEPT`** |

Max 256 KiB combining-mark ReDoS latency inside KVM VM: **`5.175 ms`** (`< 250 ms` ceiling). Auditor edits under `HearthAV/`: **`0`**.

---

## 5. Git Revertibility Table (`research/hearthprobe-deep-v1`)

| Stage | Commit / Merge SHA | Description |
| :--- | :--- | :--- |
| Base (`main`, untouched) | `50884c0` | Pre-Session-13 `main` |
| Phase 0 Toolkit Bootup | `fbc02be` | `vm_runner.py`, `subsystems.json`, 50-cite lit review, 10-KPI spec, tracker, viewer, `H1`–`H14` |
| Phase 1 Corpus Merge | `4487df8` | `--no-ff` merge of `research/hpd1/corpus` (202 unique items, 0 dupes, `M0`–`M6` runner) |
| `S13_C0_BASELINE` | `5ee986f` | KVM VM `M0`–`M2` baseline (`H1`–`H4` `REJECTED`) |
| Stream A Merge | `17edec5` | `--no-ff` merge of `research/hpd1/stream-a` (`hearthprobe_deep_stream.py`, `hearthprobe_deep_rules.py`) |
| Stream B Merge | `a3a183d` | `--no-ff` merge of `research/hpd1/stream-b` (`hearthprobe_deep.py` orchestrator) |
| Stream C Merge | `7fc1cd6` | `--no-ff` merge of `research/hpd1/stream-c` (`CUE_DEEP_PROBE`, Rust mirror, CLI, GTK UX, shipping) |
| Integration Fixes | `6ffc35d` | `hearthd` `DeepProbe` arm + initial `M5` integration fixes (`99.52%` host) |
| `S13_C1/C2` Reports | `2bbe52f` | Official KVM VM `M3` (`95.36%`), `M4` (`97.02%`), `M5` (`98.52%`) |
| Round 1 Red-Team Merge | `65791e1` | `--no-ff` merge of Law 4 Round 1 (`RC-01`–`RC-12`, `REVISE`) |
| Blue-Team Hardening | `23b2ff4` | `--no-ff` merge closing `RC-01`–`RC-12` structurally (`100/100` R1 adv, `19/19` twins) |
| Round 2 Sign-Off Merge | `3292728` | `--no-ff` merge of Law 5 **`UNCONDITIONAL ACCEPT`** (`116/116` adv, `24/24` twins) |

---

## 6. Publication Figures

- ![Controlled Ablation M0 to M6*](reports/m0_m6_ablation.png)
- ![Energy vs Grey-Zone Recall Pareto](reports/pareto_energy_detection.png)
- ![Info-Theory and Dual-Gated Separation](reports/info_theory_separation.png)
- ![Red-Team Law 4 and Law 5 Convergence](reports/redteam_convergence.png)

---

## 7. Honest Scope & Limitations (Scientific Law 7)

- **Synthetic benign fixtures only:** All dev corpora and Red-Team probes use 100% synthetic benign artifacts (RFC 2606 `*.example`, RFC 5737 TEST-NET IPs, mock keys). No wild malware executed; no EICAR written to disk.
- **Rust toolchain absence on this host:** `cargo`/`rustc` are not installed on this machine, so the new Rust modules (`hearth-fusion::mesh/{efuse,voi,mod}.rs`, `hearth-probe/src/deep/*.rs`, `hearthd/src/service.rs`) were **not** compiled or executed here. All Rust↔Python catalog/cost parity assertions were verified statically; compile and run `cargo test` on a Rust-enabled builder before release.
- **Shannon CSPRNG limit:** Pure headerless encrypted/random streams cannot be distinguished from optimal compression statically (`NAT_ML_00/01/03/04`, honest `NAT_ACC = 95.24%`), and opaque high-entropy regions are surfaced as high epistemic uncertainty $u$ (never false-alarmed as "malware" and never declared "clean").
