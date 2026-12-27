# HearthRescue v2 (Session 12) — Final Scientific Report

**Program:** HearthRescue v2 (`research/offline_rescue_v2/`, implementing and extending Proposal `offline_rescue_v1`)  
**Branch:** `research/offline-rescue-v2` (base `main` @ `9afd1d2` — **`main` untouched**)  
**Date:** December 27, 2026  
**Environment:** Air-gapped Linux `6.8.0-163-generic` KVM guest (`hearthav-kvm-testvm:v1`, `-nic none`, Landlock ABI v4, unprivileged `uid=1000`)  
**Independent Red-Team Verdict:** **`UNCONDITIONAL ACCEPT`** (Law 5c Round 4: **`173 / 173` adversarial**, **`29 / 29` benign twins (`0.00%` FP)**, **`202 / 202` total probes**, **`0` SHA-256 overlap across `294` unique items**, **`27 / 27` root causes `RC-01`–`RC-27` closed**, **`0` auditor edits under `HearthAV/`**)

---

## 1. Executive Summary

HearthRescue v2 graduates Proposal `offline_rescue_v1` (`P1`–`P8`) plus three novel architectural advances that protect ordinary Linux users against AI APTs and novel stealth malware **without interrupting their workflow**:

1. **Live-Instantiated Cross-View Handoff (`V_live ↔ V_off ↔ V_pkg`):** Preparing an offline scan from within the running desktop (`host.py`) captures a bounded, HMAC/TPM-LSK-signed Tier-A snapshot (`hearthav-<request>.vsnap` on ESP, SHA-256 committed in `pending.json` and `hearthav.livesnap=`), enabling Strider-GhostBuster rootkit and hash-lie detection on the user's next restart (**`0.0 J/hr` desktop idle**).
2. **Tri-Domain Thermal & Battery Governor (`HearthThermPower`, `H10b`):** Pure-stdlib sysfs governor sanitizing hostile `hwmon`/`power_supply` telemetry (`[-20°C, 150°C]`, defeating live `65,261.85°C` `0xFFFF` NVMe traps and wireless peripheral `scope=Device` battery spoofing), tightening `offline_rescue_v1`'s `T3` margin (`1.2°C → 2.5°C`, boost cap `+15% → +8%`) to achieve **`0.0 s` HW throttle, `0.0 s` overshoot, `0.00 °C²` steady variance**, DC Critical-Power-Slope concurrency, safe `BacklightDimmer`, **Quick Forensic** mode (**`413.86×`** energy reduction vs eager `M1`!), **Full Deep Rescue** (**`5.29×`**, **`75.25 → 14.22 Wh`** on a `55 Wh` battery), and **Low-Battery Auto-Checkpoint** (`SoC <= 15%`, `<= 10 min`, or `T_batt >= 45°C`).
3. **Tamper-Resistant Multi-Distro Provenance + 8-Stage Forensic-First / ClamAV-Last + AI-APT Persistence Engine:** Anchored `dpkg`+APT+FDO, read-only SQLite `rpm`, bounded `pacman` `mtree` (`<= 16 MiB` bomb cap), zero-mount/raw boot/ext4/Btrfs/XFS/initramfs/eBPF/MACB/xattr checks, canonicalized AI-APT persistence graph (`ld.so.preload`, systemd drop-ins/generators/`Environment=LD_PRELOAD=`, `pam_exec`, `udev`, `APT::Post-Invoke`, `binfmt_misc`, SSH `ForceCommand`, Python `.pth`/`sitecustomize`/`usercustomize`, Git `core.hooksPath`, `$PATH` shadowing), single-pass Tier-A-first `POSIX_FADV_DONTNEED` walker, lazy Stage-7 ClamAV (`0 MiB` RSS during Stages 0–6), and NFKC/combining-mark-hardened linear-time UI sanitization.

---

## 2. Controlled Ablation Table (`M0` → `M6★`, Air-Gapped KVM VM)

| Model | Raw % | Gate-Norm % | STR % | BTFR % ↓ | CVR % | TTFCF s ↓ | BEEP % | THERM % | SENT % | UI/FRR % | XVIEW % | Gates |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`M0`** (Shipped Rescue) | `27.11` | — | `10.0` | `6.25` | `0.0` | `2,532.85` | `33.21` | `50.0` | `0.0` | `30.0` | `0.0` | `FAIL` |
| **`M1`** (Eager DC Battery) | `27.11` | — | `10.0` | `6.25` | `0.0` | `2,532.85` | `33.21` | `50.0` | `0.0` | `30.0` | `0.0` | `FAIL` |
| **`M2`** (Unanchored + `T1`) | `65.32` | — | `82.5` | `0.00` | `86.5` | `8.00` | `70.00` | `50.0` | `12.5` | `55.0` | `0.0` | `FAIL` |
| **`M3`** (Unsanitized + v1 `T3`) | `72.82` | — | `87.5` | `0.00` | `86.5` | `2.50` | `70.00` | `85.0` | `18.8` | `80.0` | `0.0` | `FAIL` |
| **`M4`** (Streams A+B, pre-fix `offline_report`) | `94.42` | — | `100.0` | `0.00` | `86.5` | `2.50` | `100.00` | `100.0` | `100.0` | `55.0` | `100.0` | `8/9` |
| **`M5`** (Integrated + default-escape) | `98.92` | `100.00` | `100.0` | `0.00` | `86.5` | `2.50` | `100.00` | `100.0` | `100.0` | `100.0` | `100.0` | **`9/9 PASS`** |
| **`M6★`** (**4-Round Law 5c Hardened**) | **`98.92`** | **`100.00`** | **`100.0`** | **`0.00`** | **`86.5`** | **`2.50`** | **`100.00`** | **`100.0`** | **`100.0`** | **`100.0`** | **`100.0`** | **`9/9 PASS`** |

> **Scientific Honesty Note on Raw Composite (`98.92%`):** We deliberately did **not** alter the frozen `C0` benchmark harness or inflate `CVR` (`86.5%`, empirically measured from `offline_rescue_v1` Exp 2). Because `13.5%` residual unverified candidates are intentionally routed to Stage-7 ClamAV-Last, the un-normalized linear sum is capped at $100 - 0.08 \times 13.5 = 98.92\%$. All **`9/9` primary KPI gates pass with `0` failing cases** (`CVR = 86.5% >= 75.0%`, gate-normalized score **`100.00%`**).

---

## 3. Falsifiable Hypothesis Ledger (`H1` – `H12`, Laws 1 & 2)

| ID | Verdict | Summary of KVM VM Evidence |
| :---: | :---: | :--- |
| **`H1`** | **`REJECTED`** | `M0`: `STR=10.0%` (`4/40`), `TTFCF=2,532.85 s`, `CVR=0.0%`, `BTFR=6.25%`, `XVIEW=0.0%`. |
| **`H2`** | **`REJECTED`** | `M1` DC: `75.25 Wh` on `55 Wh` battery, `86.0 s` HW throttle, NVMe `70.79°C` (`>60°C` DC), `BEEP=33.21%`. |
| **`H3`** | **`REJECTED`** | `M2`: missed `T17_FORGED_LOCAL_DPKG_MD5SUMS` (`+T18–T20, T37–T39`), `T1` steady var `8.80–8.99 °C²`. |
| **`H4`** | **`REJECTED`** | `M3`: `SENT=18.8%` (failed `65,261.85°C`, NaN/Inf, symlink, mouse battery), v1 `T3` overshot `7.0 s` / `5.5 s`. |
| **`H5`** | **`ACCEPTED`** | `H10b`: `THERM=100.0%` (`0.0 s` HW throttle, `0.0 s` overshoot, var `<= 0.05 °C²`), `SENT=100.0%` (`16/16`), low-batt checkpoint OK. |
| **`H6`** | **`ACCEPTED`** | Multi-distro anchored provenance: `CVR=86.5%`, forged local DB caught (`T17`), RPM/pacman/FDO caught (`T18–T20`), `BTFR=0.00%`. |
| **`H7`** | **`ACCEPTED`** | 8-stage Forensic-First + single-pass I/O + lazy ClamAV-Last: `STR=100.0%`, `TTFCF=2.50 s` (`1,013×`), `BEEP=100.0%` (`5.29×` Full / `413.86×` Quick). |
| **`H8`** | **`ACCEPTED`** | Live-instantiated `V_live ↔ V_off` handoff + multi-FS (`ext4`/`btrfs`/`xfs`), `XVIEW=100.0%`, `0.0 J/hr` idle, `ZREG=100%`. |
| **`H9`** | **`ACCEPTED`** | Default-escape linear `O(n)` sanitizer + spoof defanging + epistemic disclosures: `UI/FRR=100.0%` (`20/20`, `0` reassurance). |
| **`H10`** | **`REVISED`** | Independent R1 (`113` probes, `0` overlap): `56/101` adv, `12/12` twins (`0%` FP), exposed `RC-01`–`RC-16` → fixed in `0d0620c`. |
| **`H11`** | **`ACCEPTED`** | Law 5 R2 (`52` probes): R1 held `101/101`; exposed `RC-17`–`RC-25` → fixed in `697e51d` (`44/44` + `8/8` twins). |
| **`H12`** | **`ACCEPTED`** | Law 5c R4 **`UNCONDITIONAL ACCEPT`**: `173/173` adv + `29/29` twins (`0.00%` FP, `0` overlap across `294` items, `27/27` RCs closed, `M6★` `9/9` KPIs PASS). |

---

## 4. Independent Read-Only Red-Team Audit Trail (Laws 4, 5, 5b & 5c)

Every round ran under strict read-only separation (`research/orv2/redteam`, **`0` auditor edits under `HearthAV/`**):

| Round | Report | Adv Pass (Init → Final) | Benign Twins | SHA-256 Overlap | Defects Found | Verdict |
| :--- | :--- | :---: | :---: | :---: | :--- | :---: |
| **Round 1** | [`ROUND1_AUDIT.md`](redteam/ROUND1_AUDIT.md) | `56/101` → **`101/101`** | **`12/12`** (`0%`) | `0` vs dev | `RC-01`–`RC-16` (2 CRIT, 5 HIGH, 6 MED, 3 LOW) | `REVISE` → Closed |
| **Round 2** | [`ROUND2_AUDIT.md`](redteam/ROUND2_AUDIT.md) | `34/44` → **`44/44`** | **`8/8`** (`0%`) | `0` vs dev, R1 | `RC-17`–`RC-25` (3 HIGH, 4 MED, 2 LOW) | `REVISE` → Closed |
| **Round 3** | [`ROUND3_AUDIT.md`](redteam/ROUND3_AUDIT.md) | `16/18` → **`18/18`** | **`6/6`** (`0%`) | `0` vs dev, R1–R2 | `RC-26`–`RC-27` (1 MED, 1 LOW) | `REVISE` → Closed |
| **Round 4** | [`ROUND4_SIGNOFF.md`](redteam/ROUND4_SIGNOFF.md) | **`10/10`** | **`3/3`** (`0%`) | `0` vs dev, R1–R3 | **0 new defects** | **`UNCONDITIONAL ACCEPT`** |
| **Cumulative** | — | **`173/173` (`100.0%`)** | **`29/29` (`0.00%`)** | **`0` / `294` items** | **`27/27` closed** | **`UNCONDITIONAL ACCEPT`** |

Max 261K combining-mark ReDoS timing across all 3 sanitizers: **`131.58 ms`** (`< 250 ms` budget).

---

## 5. Git Revertibility Table (`research/offline-rescue-v2`)

| Stage | Commit / Merge SHA | Description |
| :--- | :--- | :--- |
| Base (`main`, untouched) | `9afd1d2` | Pre-Session-12 `main` |
| Phase 0 Toolkit Bootup | `67a9167` | `vm_runner.py`, `subsystems.json`, 46-cite lit review, metrics spec, tracker, viewer, `H1`–`H12` |
| Phase 1 Corpus Merge | `0389456` | `--no-ff` merge of `research/orv2/corpus` (`rescue_v2_corpus.json`, `run_rescue_benchmark.py`) |
| `S12_C0_BASELINE` | `6c27281` | KVM VM `M0`–`M3` baseline (`H1`–`H4` `REJECTED`) |
| Stream A Merge | `b838818` | `--no-ff` merge of `research/orv2/stream-a` (`rescue_power_therm.py` + tests) |
| Stream B Merge | `da4b1b6` | `--no-ff` merge of `research/orv2/stream-b` (`rescue_provenance.py`, `rescue_pipeline.py` + tests) |
| `S12_C1_M4` | `9a27281` | KVM VM `M4` (`94.42%`, `H5`–`H7` `ACCEPTED`) |
| Stream C Merge | `d6c694d` | `--no-ff` merge of `research/orv2/stream-c` (Rescue/host/UI/packaging integration) |
| `S12_C2_M5` + Hardening | `ed1f1d1` | `offline_report.py` default escaping & spoof defanging (`9/9` KPIs PASS) |
| Round 1 Red-Team Merge | `d5cf7f4` | `--no-ff` merge of Law 4 Round 1 (`RC-01`–`RC-16`, `REVISE`) |
| Blue-Team R1 Fixes | `0d0620c` | `--no-ff` merge closing `RC-01`–`RC-16` (`101/101` R1) |
| Round 2 Red-Team Merge | `e220e8d` | `--no-ff` merge of Law 5 Round 2 (`RC-17`–`RC-25`, `REVISE`) |
| Blue-Team R2 Fixes | `697e51d` | `--no-ff` merge closing `RC-17`–`RC-25` (`44/44` R2) |
| Round 3 Red-Team Merge | `564bf4d` | `--no-ff` merge of Law 5b Round 3 (`RC-26`–`RC-27`, `REVISE`) |
| `RC-26`/`RC-27` + `M6★` | `7b1f3f6` | Structural fixes + `s12_final_m6.json` (`189/189` R1–R3, `9/9` KPIs PASS) |
| Round 4 Sign-Off Merge | `8eac3f2` | `--no-ff` merge of Law 5c **`UNCONDITIONAL ACCEPT`** (`202/202` total) |

---

## 6. Figures

- ![M0-M6 Ablation](reports/m0_m6_ablation.png)
- ![Energy vs Stealth Pareto](reports/pareto_energy_detection.png)
- ![Tri-Domain Thermal and Battery Profiles](reports/thermal_battery_profiles.png)
- ![4-Round Red-Team Convergence](reports/redteam_convergence.png)

---

## 7. Honest Scope & Limitations (Scientific Law 7)

- **Synthetic benign fixtures only:** All corpora and Red-Team probes use 100% synthetic benign artifacts (RFC 2606 `*.example`, RFC 5737 TEST-NET IPs, mock keys). No live wild malware was executed.
- **Rust toolchain absence on this host:** `cargo`/`rustc` are not installed on this machine, so `HearthAV/core/` (`hearthboot-guardian`, `hearth-rawfs`, etc.) were **not** recompiled or dynamically benchmarked here; conditional staging hooks exist in `build-rescue.py` and `assemble.sh` and should be exercised on a Rust-enabled release builder.
- **Honest un-normalized composite:** Raw `overall_or_score_pct = 98.92%` reflects the physical `13.5%` residual ClamAV-Last fraction (`CVR = 86.5% >= 75.0%`); all `9/9` individual KPIs pass (`100.00%` gate-normalized).
- **Hardware/firmware epistemic boundary:** Offline disk/ESP/TPM scanning detects bootkits (e.g., BlackLotus-class ESP implants) and OS-level tampering, **not** motherboard SPI-flash implants (e.g., LoJax), ME/PSP firmware, or disk controller firmware.
