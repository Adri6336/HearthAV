# HearthRescue v2: Forensic-First, Live-Instantiated Cross-View, and Tri-Domain Thermal/Battery-Optimal Offline Malware Defense

**Program:** HearthAV Session 12 (`research/offline_rescue_v2/`, implementing Proposal `offline_rescue_v1`)  
**Date:** December 27, 2026  
**Authors:** HearthAV Security Research Team (multi-agent branch-isolated methodology, Laws 1–7)  
**Environment:** Air-gapped Linux `6.8.0-163-generic` KVM guest (`-nic none`, Landlock ABI v4, unprivileged `uid=1000`)  
**Independent Red-Team Sign-Off:** **`UNCONDITIONAL ACCEPT`** (`173/173` adversarial, `29/29` benign twins, `0` SHA-256 overlap across `294` unique items, `27/27` defects closed)

> [!NOTE]
> **Post-Audit Discrepancy Note (verified against live `main`):**
> - **Rust toolchain availability:** Line 69 notes `cargo`/`rustc` were absent on the Session 12 research host so `HearthAV/core/` Rust binaries were not recompiled during that session; on current `main`, the Rust workspace builds offline under Rust `1.95` and passes all `616` unit tests.
> - **Debian Live RAM requirements:** Live code (`HearthAV/boot_rescue/rescue/{assemble.sh,medium,controller.py}` and `HearthAV/src/offline_rescue/rescue_pipeline.py`) concatenates both SquashFS images plus the ClamAV database inside `initrd.img` (`<= 768 MiB`), moves them into an `800 MiB` `tmpfs`, and boots with `noswap`. Under `ClamAVLastPlanner`, `Quick Forensic` spawns `0` ClamAV workers (`~2 GiB` code-derived floor), while `Full Deep` spawns `1` worker below `16 GiB` (`~4 GiB` code-derived floor, `6–8 GiB` comfortable for `768 MiB` `tmpfs` archive unpacking) and `2` workers at `>= 16 GiB`. `HearthAV/docs/guides/RESCUE.md:40` still lists legacy `8 GiB+` guidance from multi-worker Rescue v1, and end-to-end Debian Live VM tests (`VM-RESCUE.md`, `VM-RESCUE-RETEST.md`) ran at `8 GiB`.

---

## Abstract

When an advanced persistent threat (APT) or autonomous AI-assisted implant compromises a Linux system, the running kernel can no longer be trusted to report on its own integrity (Petroni et al., 2004; Garfinkel & Rosenblum, 2003). Existing offline rescue media invert the optimal forensic order—eagerly spawning memory-heavy signature scanners (`clamscan`: `7.62 s` cold start, `968.03 MiB` RSS/worker, `17.81 MiB/s`) across mounted ext4 filesystems only, while ignoring raw-disk/boot layers, package provenance, live-to-offline cross-view discrepancies, multi-distro filesystems, and laptop thermal/battery physics.

We design, implement, and adversarially evaluate **HearthRescue v2**, combining: (1) a **live-instantiated `V_live ↔ V_off ↔ V_pkg` cross-view handoff** (`hearthav-<request>.vsnap`) scheduled with zero desktop idle energy (`0.0 J/hr`) on the user's next restart; (2) an **8-stage Forensic-First / ClamAV-Last pipeline** integrating anchored multi-distro provenance (`dpkg`+APT+FDO, read-only SQLite `rpm`, bounded `pacman` `mtree`), raw boot/ESP/LUKS/ext4/Btrfs/XFS/initramfs/eBPF/MACB/xattr forensics, canonicalized AI-APT persistence graphs, and single-pass `POSIX_FADV_DONTNEED` I/O hygiene; (3) **`HearthThermPower` (`H10b`)**, a sentinel-sanitized, tri-domain CPU/NVMe/Battery PID + `dT/dt` governor protecting silicon, NAND endurance, and Li-ion cells across AC and unplugged DC operation; and (4) **linear-time NFKC/combining-mark-hardened UI sanitization** with contrastive Miller (2019) explanations and explicit SPI-flash firmware boundaries. Across controlled ablations (`M0`→`M6★`) inside an air-gapped KVM VM, stealth/AI-APT recall rose from **`10.0%` to `100.0%`**, Time-to-First-Critical-Finding fell **`1,013×`** (`2,532.85 s → 2.50 s`), laptop scan energy dropped **`5.29×`** (Full Deep: `75.25 → 14.22 Wh` on a `55 Wh` battery) to **`413.86×`** (Quick Forensic), hardware throttling and thermal overshoot fell to **`0.0 s`** (`0.00 °C²` steady variance), and **`9/9` primary KPI gates passed** (`98.92%` raw un-normalized / `100.00%` gate-normalized). Four rounds of strictly read-only independent Red-Team audits uncovered and drove structural root-cause closure of **27 real defects (`RC-01`–`RC-27`)**, converging to **`UNCONDITIONAL ACCEPT`**.

---

## 1. Threat Model & Ethical Mandate

Most Linux desktop users lack effective defense-in-depth against modern APTs and autonomous agentic AI campaigns capable of rapidly composing multi-step persistence chains (`systemd` drop-ins, `Environment=LD_PRELOAD=`, `pam_exec`, `udev` `RUN`/`IMPORT`, `APT::Post-Invoke`, Python `.pth`/`usercustomize.py`, Git `core.hooksPath`, `$PATH` shadowing, and forged local package manifests) (USENIX Security *SoK: Agentic AI Systems*). HearthRescue v2 treats the live OS as potentially untrusted during offline investigation while honoring two user-centered constraints: **zero workflow interruption** (desktop staging happens once and executes on the next restart at `0.0 J/hr` idle) and **zero silent harm** (no writes to scanned disks, no overheating, no dead batteries mid-scan, no false reassurance).

---

## 2. Mathematical & Physical Models

### 2.1 Provenance-Filtered ClamAV-Last Cost & DRAM Envelope

Given $N$ files totaling $B$ bytes with duplicate fraction $d$, anchored package-provenance fraction $p$, and residual ClamAV-eligible fraction $f_{\text{clam}} = c(1 - p - d)$, deferring ClamAV strictly to Stage 7 eliminates per-worker startup cost (`T_cold = 7.6218 s`, `968.03 MiB` `VmHWM`) from Stages 0–6 (`0 MiB` RSS) and drops `86.5%` of ClamAV workload (`CVR = 86.5%`). Total `TTFCF` falls from `2,532.85 s` (`M0`) to `2.50 s` (`M6★`, **`1,013×`** speedup). On RAM-only Live ISOs with no swap, capping Stage-7 workers to $W_c \in \{1 (\le 8\text{ GiB}), 2 (\ge 16\text{ GiB})\}$ prevents OOM cascades caused by eager `W_0 = 6` spawning (`5,808.2 MiB`).

### 2.2 Coupled 4-Node Thermal & Battery RC Model (`H10b`)

Extending Skadron et al. (TACO 2004), JEDEC JESD218B, and Waldmann et al. (*J. Power Sources* 2014), we couple CPU, NVMe, chassis, and Li-ion battery nodes under an anti-windup PID + $dT/dt$ feed-forward controller:

$$u_k(t) = \text{clip}\!\left(u_0 + K_p e_k(t) + K_i \int e_k(\tau)\,d\tau - K_d \frac{dT_k}{dt}, \; u_{\min}, \; 1.0\right), \quad e_k(t) = (T_{k,\text{safe}} - 2.5^\circ\text{C}) - T_k(t)$$

with phase-coupling boost capped at `+8%` (tightened from `offline_rescue_v1`'s `1.2°C` margin and `+15%` boost, eliminating the `7.0 s / 5.5 s` overshoot). All `hwmon` inputs are sanitized strictly to `[-20°C, 150°C]` (defeating `0xFFFF` Kelvin `65,261.85°C` NVMe sentinels; NVMe polled at `1–2 s` cadence). On DC battery, Critical-Power-Slope concurrency (Miyoshi et al., ICS 2002), safe backlight dimming (Carroll & Heiser, USENIX ATC 2010), and `SoC <= 15%` / `<= 10 min` / `T_batt >= 45°C` auto-checkpointing (Birkl et al., *J. Power Sources* 2017) preserve partial evidence without draining cells to `0%`.

---

## 3. System Architecture

- **[`rescue_power_therm.py`](../../HearthAV/src/offline_rescue/rescue_power_therm.py)** (Stream A): Hardened `O_NOFOLLOW` sysfs reader, sentinel sanitization, `scope=Device` peripheral battery exclusion, `TriDomainGovernor` (`H10b`), `BacklightDimmer`, energy estimator, and 4-node RC simulator.
- **[`rescue_provenance.py`](../../HearthAV/src/offline_rescue/rescue_provenance.py)** (Stream B): Anchored `DpkgProvenanceOracle` (MD5/SHA-1/SHA-256/SHA-512 APT anchor verification), `O_NOFOLLOW` step-walked read-only `sqlite3` `RpmProvenanceOracle`, bounded `<= 16 MiB` `PacmanProvenanceOracle`, ELF `.note.package` (`0xCAFE1A7E`) parser, and fail-closed `can_bypass_clamav()`.
- **[`rescue_pipeline.py`](../../HearthAV/src/offline_rescue/rescue_pipeline.py)** (Stream B): `NonFloodableFindingQueue`, Stages 0–6 raw/boot/kernel/cross-view/AI-APT persistence analyzers, concatenated multi-segment cpio initramfs scanner, `TieredSinglePassWalker` (`POSIX_FADV_SEQUENTIAL` + post-consumer `POSIX_FADV_DONTNEED`), `ClamAVLastPlanner`, `run_guardian_subprocess`, contrastive plain-English summaries, and epistemic boundary disclosure.
- **Integration (Stream C):** [`offline_report.py`](../../HearthAV/src/offline_rescue/offline_report.py) (v1/v2 decode, default-escaped linear sanitizer, NFKC + combining-mark spoof defanging, canonical `FIRMWARE_BOUNDARY_NOTICE`), [`host.py`](../../HearthAV/boot_rescue/offline_boot/host.py) (bounded `livesnap` capture, digest pin, restart re-verify, cleanup), [`controller.py`](../../HearthAV/boot_rescue/rescue/controller.py) (`boot_extras` fail-closed, `ext4`/`btrfs`/`xfs`, lazy Stage-7 ClamAV, `auto_checkpoint`), [`app.py`](../../HearthAV/boot_rescue/rescue/app.py) & [`offline_ui.py`](../../HearthAV/src/desktop_ui/offline_ui.py) (thermal/battery strip, Quick/Full mode, readiness line, zero-idle staging copy), and `base.sh` / `assemble.sh` / `build-rescue.py` / `build-offline.py` (`fs/btrfs` & `fs/xfs` retained; `drivers/net` & `net` kept stripped for air-gap).

---

## 4. Empirical Results (Air-Gapped Linux 6.8 KVM VM)

### 4.1 Ablation Summary (`M0` → `M6★`)

| Model | STR | BTFR | CVR | TTFCF | Full Energy | Quick Savings | HW Throttle | Safe Overshoot | SENT | UI/FRR | XVIEW |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`M0`** (Shipped) | `10.0%` | `6.25%` | `0.0%` | `2,532.85 s` | `75.25 Wh` | `1.00×` | `86.0 s` | `251.5 s` | `0.0%` | `30.0%` | `0.0%` |
| **`M2`** (Unanch+`T1`) | `82.5%` | `0.00%` | `86.5%` | `8.00 s` | — | — | `0.0 s` | `6.5 s` | `12.5%` | `55.0%` | `0.0%` |
| **`M3`** (Unsan+v1 `T3`) | `87.5%` | `0.00%` | `86.5%` | `2.50 s` | — | — | `0.0 s` | `7.0 s` | `18.8%` | `80.0%` | `0.0%` |
| **`M6★`** (**Final**) | **`100.0%`** | **`0.00%`** | **`86.5%`** | **`2.50 s`** | **`14.22 Wh`** | **`413.86×`** | **`0.0 s`** | **`0.0 s`** | **`100.0%`** | **`100.0%`** | **`100.0%`** |

### 4.2 Four-Round Independent Red-Team Convergence

Strictly read-only audits (`0` auditor edits under `HearthAV/`) across **202 SHA-256-disjoint probes** (`0` overlap with `92` dev items = `294` unique items) uncovered **27 real defects (`RC-01`–`RC-27`)**, including non-MD5 APT anchor bypass (`RC-01`), silent `boot_extras()` livesnap drop (`RC-02`), concatenated dual-cpio & symlinked `/init` bypasses (`RC-17`, `RC-18`), systemd `Environment=LD_PRELOAD=` (`RC-20`), `udev` `IMPORT{program}+=` (`RC-21`), and NFKC/combining-mark interleaved verdict spoofs (`RC-23`, `RC-27`). All 27 were closed structurally and re-verified in Round 4 (`UNCONDITIONAL ACCEPT`: `173/173` adv, `29/29` twins, `0.00%` FP, max 261K combining-mark ReDoS `131.58 ms < 250 ms`).

---

## 5. Honest Limitations & Future Work (Law 7)

Synthetic benign corpora do not guarantee detection of every novel wild APT. Because `cargo`/`rustc` were absent on this research host, `HearthAV/core/` Rust binaries were not recompiled or dynamically benchmarked here; full compiled `hearthboot-guardian` ISO integration testing remains recommended on a Rust-enabled build runner. Raw composite score is **`98.92%`** (`100.00%` gate-normalized) solely because the honest `13.5%` residual fraction remains assigned to Stage-7 ClamAV-Last. Disk/ESP/TPM scanning cannot inspect motherboard SPI-flash implants (e.g., LoJax).

---

## 6. References

Full annotated bibliography of all **46 peer-reviewed papers and technical specifications** lives in [`research/offline_rescue_v2/LITERATURE_REVIEW.md`](../offline_rescue_v2/LITERATURE_REVIEW.md), including: Garfinkel & Rosenblum (NDSS 2003), Wang et al. (DSN 2005), Petroni et al. (USENIX Sec 2004), Jiang et al. (ACM CCS 2007), Jones et al. (VEE 2008), Parno et al. (IEEE S&P 2010), Halderman et al. (USENIX Sec 2008), Rutkowska (2009), ESET LoJax (2018), Binarly/MSRC BlackLotus (2023), Eclypsium BootHole (2020), TCG TPM 2.0 Rev. 01.59, Sailer et al. (USENIX Sec 2004), Carrier (2005), Fairbanks (DFRWS 2012), Rodeh et al. (ACM TOS 2013), Sweeney et al. (USENIX ATC 1996), Thierry & Müller (DFRWS EU 2022), Palmbach & Breitinger (DFRWS USA 2020), Garfinkel (DFRWS 2007, 2010), Pal & Memon (IEEE SPM 2009), Kim & Spafford (ACM CCS 1994), Cozzi et al. (IEEE S&P 2018), NIST NSRL RDSv3, FDO ELF `.note.package`, Roussev (DFRWS 2010), MITRE ATT&CK®, ClamAV Architecture, Souri & Hosseini (2018), Linux `posix_fadvise`/`mincore`, Axboe `io_uring` (2019), Skadron et al. (ACM TACO 2004), Brooks & Martonosi (HPCA 2001), JEDEC JESD218B, NVMe 2.0 HCTM, Miyoshi et al. (ICS 2002), Carroll & Heiser (USENIX ATC 2010), Le Sueur & Heiser (HotPower 2010; USENIX ATC 2011), Horowitz (ISSCC 2014), Waldmann et al. (*J. Power Sources* 2014), Birkl et al. (*J. Power Sources* 2017), USENIX Security *SoK: Attack and Defense Landscape of Agentic AI Systems*, Akhawe & Felt (USENIX Sec 2013), and Miller (*Artificial Intelligence* 2019).
