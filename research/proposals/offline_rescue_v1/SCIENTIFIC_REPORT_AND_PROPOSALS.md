# Scientific Research Report & Architectural Proposals: Next-Generation Offline Rescue ISO (`HearthRescue v2`)

**Program:** Pre-Session 11 Scientific Feasibility Study (`research/proposals/offline_rescue_v1/`)  
**Date:** December 27, 2026  
**Environment:** Pop!_OS 22.04 LTS (`jammy`), Linux x86_64, 11th Gen Intel Core i5-11600K (6C/12T), dual NVMe SSDs (`hwmon1`, `hwmon2`), `intel_pstate`, `libclamav` (`clamscan`) + `/var/lib/clamav/` (`167.51 MiB`), live HearthAV modules (`hearthprobe.py`, `e2fsprogs` unprivileged image tools)  
**Scope:** Pure scientific research, capability audit, literature synthesis, and reproducible experiments. **Zero production files under `HearthAV/` were modified.**

---

## 1. Abstract & Ethical Mandate

When a user suspects a rootkit, bootkit, firmware downgrade, supply-chain binary tamper, or persistent stealth implant, **the live operating system can no longer be trusted to report on itself**. HearthAV's dedicated offline Rescue ISO exists to give ordinary people and defenders an honest, air-gapped, last-resort instrument: the user plugs the machine into AC power, boots clean external media, and investigates the *hardest-to-find* threats—fast, efficiently, thoroughly, without overheating the laptop or SSD, and using **ClamAV strictly as a last-step sweep** over residual unverified files.

This study audits what HearthAV already ships vs. what already exists unintegrated in `HearthAV/core/`, synthesizes **34 peer-reviewed and technical specification references** ([`LITERATURE_REVIEW.md`](LITERATURE_REVIEW.md)), and executes **five reproducible experiments** (100% benign synthetic fixtures, zero malware, zero EICAR written to disk, zero `sudo`). Our central empirical findings are stark:

1. **Massive Unintegrated Asset (`18.85×` Gap):** HearthAV already contains **`82,616` LOC across `81` zero-unsafe Rust files** (`hearthboot-guardian` + 6 forensic/probe crates + `hearth-scan-worker`), yet the shipped `HearthAV-Rescue-amd64.iso` runs a **`4,382` LOC** ClamAV-first, ext4-only Python + C11 pipeline covering only **`12.5%` (`2.0/16`)** of required offline forensic & operational dimensions (`H1 REJECTED`).
2. **ClamAV-First Bottleneck Proven Live:** A single `clamscan` worker requires **`7.6218 s` cold start**, **`968.03 MiB` peak RSS (`VmHWM`)**, and scans at only **`17.81 MiB/s` amortized (`61.41 ms/file`)**. By contrast, parsing all **`2,952` `dpkg` `.md5sums` files (`337,683` paths)** takes **`372.49 ms`**, and cryptographic verification runs at **`255.07 MiB/s` (`5,635.5 files/s`, `14.3×` faster than ClamAV)**. Inverting to **Forensic-First + Provenance Filtering + ClamAV-Last** cuts ClamAV workload by **`86.5%`**, reduces total 8 GiB scan time **`3.93×` (`M1`) to `4.31×` (`M2`)**, and accelerates **Time-to-First-Critical-Finding (`TTFCF`) by `316.6×` (`M1`) to `1,013.2×` (`M2`)** (`H2 REJECTED`, `H3 ACCEPTED`).
3. **Stealth Blind Spots Closed:** Against 12 hard-to-find offline stealth threat vectors + 4 minimal-pair benign twins on a real synthetic GPT + FAT32 ESP + ext4 disk image, the current Rescue mounted-VFS model (`R0`) caught only **`4/12` (`33.33%`)** (`H4 REJECTED`). The proposed 7-stage Forensic-First + ClamAV-Last pipeline (`R1`) caught **`12/12` (`100.0%`)** with **`0.0%` benign-twin FPR**, **`0.13 ms` TTFCF**, and sent only **`1/15` files** to Stage 7 ClamAV-Last (`H5 ACCEPTED`).
4. **I/O & Page-Cache Hygiene Validated:** Tier-prioritized traversal completed critical Tier-A paths **`10.67×` faster** (`20.46 ms` vs `218.4 ms`), inode-sorted + hardlink-dedup sequential hashing achieved **`840.22 MiB/s` (`17,371.3 files/s`)** on warm cache, and `POSIX_FADV_DONTNEED` evicted **`100.0%` (`1,024 → 0` pages)** verified live via `mincore(2)` (`H7 ACCEPTED`).
5. **Dual-Domain Thermal Control Is Mandatory & Must Sanitize Firmware:** Live `hwmon` auditing caught **`2` real NVMe firmware sentinel traps (`65,261.85°C`!)** and **`4` missing `crit` thresholds** (`H8 REJECTED`). Safe hardware step calibration measured **`+15.75°C` (`40.25°C → 56.0°C`)** in 6 s and **`7,271.6 µs` mean poll overhead**. In 300 s coupled RC ODE simulations (Skadron et al.), uncontrolled max-concurrency (`T0`) triggered **`87.0 s` (ultrabook)** and **`126.0 s` (aged/dusty laptop)** of hardware throttling (`H9 REJECTED`). Pure dual-domain PID (`T2`) achieved **`0.0 s` throttling**, **`0.00 °C²` steady variance**, and **`+6.3%` to `+7.5%` more work** than Bang-Bang (`T1`), while our initial `T3` phase-boost ramp hit **`7.0 s`/`5.5 s`** minor overshoot—strictly failing our `<= 5.0 s` gate (`H10 REJECTED`, yielding revised **`H10b`** for Session 11!).

We conclude with **eight concrete architectural proposals (`P1`–`P8`)** and a formal Session 11 KVM/Red-Team verification roadmap.

---

## 2. Offline Threat Taxonomy (7 Layers of Hardest-to-Find Threats)

| Layer | Threat Class | Why Online OS & ClamAV-First Miss It | Primary Offline Defense |
| :---: | :--- | :--- | :--- |
| **L1** | **Firmware & Boot-Chain** (UEFI/ESP bootkits like BlackLotus, `grub.cfg` downgrades, rogue `BootOrder`/`PK`/`db`) | Runs before the OS and kernel LSM; invisible to rootfs mounts | `hearth-tpm-attest` + `efivars` drift + `hearth-rawfs` FAT32/PE32+/`bootcfg` |
| **L2** | **Raw-Disk Hidden Regions** (MBR/GPT inter-partition gaps, unallocated blocks, deleted inodes, file tail slack past `i_size`, dirty JBD2) | Standard VFS `mount -o ro,noload` hides unlinked files, slack bytes, and unplayed journal ops | Zero-mount `hearth-rawfs` + `SEAM-01` carving into `hearth-probe` |
| **L3** | **Kernel & Early-Boot Implants** (shadowed initramfs `/init`, rogue/unsigned `.ko*` LKMs, persistent/carved `EM_BPF` objects) | Loaded silently during boot or hidden from `lsmod`/`bpftool` by rootkits | `hearth-kernel-forensics` + `SEAM-02` ESP↔rootfs initrd cross-check |
| **L4** | **Cryptographic Provenance Tampering** (trojanized `/usr/bin/*` binaries, clean wrappers with zero AV signatures) | Legitimate filenames, clean metadata, zero byte signatures | `hearth-provenance` (`dpkg` md5sums + external OpenPGP APT anchor + ELF `.note.package`) |
| **L5** | **Anti-Forensics & Stealth Metadata** (MACB timestomping, malicious `security.capability` fscaps, encoded `user.*` xattrs, BiDi `U+202E` filenames) | Invisible to content-only scanners; deceives human review | `hearth-rawfs` MACB/xattr auditors + RFC 8259/BiDi/ANSI sanitizer |
| **L6** | **Persistence Graphs & Living-Off-The-Land** (`/etc/ld.so.preload`, systemd generators, PAM/udev/cron/Python-AST chains) | Benign individual utilities composed into stealth execution graphs | `hearth-crossview` persistence graph + `SEAM-03` target chaining + 7 kill chains |
| **L7** | **Known Cross-Platform Residuals** (Windows/macro/archive payloads resting in user folders or polyglots) | Low semantic footprint in Linux persistence trees | **Stage 7 Deferred ClamAV-Last Sweep** (residual unverified candidates only) |

---

## 3. Mathematical Framework

### 3.1 Provenance-Filtered, ClamAV-Last Scan Cost & `TTFCF`

Let a volume contain $N$ regular files totaling $B$ bytes, with hardlink/content duplicate fraction $d$, cryptographically verified package-provenance fraction $p$, and residual ClamAV-eligible candidate fraction $c$ inside the unverified set ($c \in (0, 1]$).

- **Current Eager ClamAV-First Cost (`M0`, $W_0$ parallel workers):**
  $$T_{M0} = T_{\text{cold}} + \frac{N \cdot t_{\text{clam}} + B / r_{\text{clam}} + N \cdot t_{\text{hp,py}}}{W_0}, \qquad \text{TTFCF}_{M0} \approx T_{\text{cold}} + \frac{T_{M0} - T_{\text{cold}}}{2}$$
- **Proposed Forensic-First + ClamAV-Last Cost (`M1`/`M2`):**
  Let $f_{\text{res}} = 1 - p - d$ be the unverified unique fraction, and $f_{\text{clam}} = c \cdot f_{\text{res}}$ the residual candidate fraction routed to Stage 7:
  $$T_{\text{FF}} = \underbrace{\frac{B / r_{\text{hash}}}{W_h}}_{\text{Provenance + Dedup}} + \underbrace{\frac{f_{\text{res}} N \cdot t_{\text{probe}}}{W_p}}_{\text{Multi-Stage Probe}} + \underbrace{T_{\text{cold}} + \frac{f_{\text{clam}}(N \cdot t_{\text{clam}} + B / r_{\text{clam}})}{W_c}}_{\text{Deferred Stage-7 ClamAV-Last}}$$
  Crucially, **$\text{TTFCF}_{\text{FF}} \ll \text{TTFCF}_{M0}$** because Stages 0–4 (TPM, ESP, rawfs, initramfs, provenance, persistence) complete **before ClamAV even initializes (`T_cold = 7.62 s` deferred completely)**.

### 3.2 Live-ISO RAM Envelope Budget

Because Rescue runs entirely from RAM with **no swap**, peak resident memory must strictly satisfy:
$$M_{\text{squashfs}} + M_{\text{os}} + \max\!\left(M_{\text{forensic}}, \; W_c \cdot M_{\text{clam\_rss}}\right) + M_{\text{headroom}} \le M_{\text{total}}$$
In `M0`, eager pre-mount spawning scales $W_0 \in [1, 6]$ up to **`5,808.2 MiB`** of ClamAV RSS alone on 16–32 GiB systems. In `M1`/`M2`, ClamAV stays at **`0 MiB`** during Stages 0–6 and spawns only $W_c \in \{1, 2\}$ workers in Stage 7 (`968–1,936 MiB`), freeing up to **`3,872.1 MiB`** of headroom for raw-disk/archive analysis without risking OOM.

### 3.3 Coupled Dual-Domain Thermal RC Model & Control Law (Skadron et al.)

Even on AC power, a thin-and-light laptop running a minimal Live ISO (no `thermald`, no fan-curve daemon) risks silicon `PROCHOT` throttling and accelerated JEDEC NAND flash retention loss. We model coupled CPU, NVMe, and chassis nodes with thermal capacitances $(C_{\text{cpu}}, C_{\text{nvme}}, C_{\text{ch}})$ and resistances $(R_{\text{cpu}}, R_{\text{nvme}}, R_{\text{ch}}, R_{\text{couple}})$:
$$C_{\text{cpu}} \frac{dT_{\text{cpu}}}{dt} = P_{\text{cpu}}(u_{\text{cpu}}) - \frac{T_{\text{cpu}} - T_{\text{amb}}}{R_{\text{cpu}}} - \frac{T_{\text{cpu}} - T_{\text{ch}}}{R_{\text{couple}}}$$
$$C_{\text{nvme}} \frac{dT_{\text{nvme}}}{dt} = P_{\text{nvme}}(u_{\text{nvme}}) - \frac{T_{\text{nvme}} - T_{\text{amb}}}{R_{\text{nvme}}} - \frac{T_{\text{nvme}} - T_{\text{ch}}}{1.8\, R_{\text{couple}}}$$
$$C_{\text{ch}} \frac{dT_{\text{ch}}}{dt} = \frac{T_{\text{cpu}} - T_{\text{ch}}}{R_{\text{couple}}} + \frac{T_{\text{nvme}} - T_{\text{ch}}}{1.8\, R_{\text{couple}}} - \frac{T_{\text{ch}} - T_{\text{amb}}}{R_{\text{ch}}}$$
Each domain is governed by a **clamped anti-windup PID + $dT/dt$ feed-forward controller**:
$$u_k(t) = \text{clip}\!\left(u_0 + K_p e_k(t) + K_i \int e_k(\tau)\,d\tau - K_d \frac{dT_k}{dt}, \; u_{\min}, \; 1.0\right), \quad e_k(t) = (T_{k,\text{safe}} - m_k) - T_k(t)$$
where $m_k$ is the thermal headroom margin and every `hwmon` threshold is sanitized strictly to $[-20^\circ\text{C}, 150^\circ\text{C}]$ before use.

---

## 4. Complete Falsifiable Hypothesis Ledger (`H1`–`H10`)

Per HearthAV **Laws 1 & 2** (*falsifiable hypotheses before conclusions; embrace `REJECTED` verdicts*), every hypothesis records its exact pre-registered gate, empirical measurement, and verdict:

| ID | Hypothesis | Acceptance Gate | Measured Result | Verdict |
| :---: | :--- | :--- | :--- | :---: |
| **`H1`** | Current Rescue ISO integrates `hearthboot-guardian` and covers `>= 80%` of 16 offline dimensions. | `integrated == True` AND `cov >= 80%` | `integrated = False`, **`12.5%`** (`2.0/16`: 1 impl, 3 partial, 12 missing) | **`REJECTED`** |
| **`H2`** | Eager pre-mount ClamAV startup is lightweight (`< 3.0 s`, `< 512 MiB` RSS/worker). | `cold_s < 3.0` AND `rss_mib < 512` | **`7.6218 s`** cold start, **`968.03 MiB`** peak `VmHWM`/worker | **`REJECTED`** |
| **`H3`** | Forensic-First + `dpkg` provenance + ClamAV-Last cuts ClamAV work `>= 60%` and speeds `TTFCF >= 5×`. | `red >= 60%` AND `TTFCF >= 5×` | **`86.5%` reduction**, `TTFCF`: **`316.6×` (`M1`) / `1,013.2×` (`M2`)** | **`ACCEPTED`** |
| **`H4`** | Current Rescue mounted-VFS baseline (`R0`) catches `>= 70%` of 12 stealth offline threats. | `R0 det >= 70%` | **`4/12` (`33.33%`)**, missed `8` (`T01`–`T06`, `T09`, `T10`) | **`REJECTED`** |
| **`H5`** | Proposed 7-stage `R1` catches `100%` (`T01`–`T12`), `0%` twin FPR, and catches `T12` in Stage 7. | `det == 100%` AND `FPR == 0%` AND `T12 -> S7` | **`12/12` (`100.0%`)**, **`0.0%` FPR**, `T12 = S7_clamav_last` | **`ACCEPTED`** |
| **`H6`** | Unmodified `hearthprobe.py` produces `0%` `T3`/`T4` FPs on 60 real Pop!_OS binaries. | `t3_t4_fp_count == 0` | **`0/60` (`0.0%`)**, all 60 scored `T0` (caveat: sample $n=60$; prior study saw `2/60` on `pop-system-updater` / `gnome-shell-perf-tool` → still fuse provenance!) | **`ACCEPTED`** |
| **`H7`** | Tier-prioritized traversal finishes Tier-A `>= 2×` faster and `POSIX_FADV_DONTNEED` evicts `>= 90%`. | `speedup >= 2.0×` AND `evict >= 90%` | **`10.67×`** (`20.46` vs `218.4 ms`), **`100.0%`** evicted (`1,024 → 0`) | **`ACCEPTED`** |
| **`H8`** | Naive sysfs `hwmon` parsing sees zero invalid/sentinel thresholds on real hardware. | `sentinel_count == 0` | **`2` sentinels (`65,261.85°C`)**, **`4` missing `crit` thresholds** | **`REJECTED`** |
| **`H9`** | Uncontrolled max-concurrency (`T0`) avoids hardware throttling on plugged-in laptops. | `0 s` throttle on ultrabook & dusty | Ultrabook: **`87.0 s`**, peak `95.22°C`/`71.2°C`; Dusty: **`126.0 s`**, peak `95.32°C`/`78.17°C` | **`REJECTED`** |
| **`H10`** | Stage-aware predictive PID (`T3`) achieves `0 s` hw throttle, `<= 5 s` over safe ceil, lower var than `T1`. | `0 s` hw AND `<= 5 s` over AND `var(T3)<var(T1)` | `0.0 s` hw throttle, `var=0.10` vs `8.85` (**`88.5×` smoother**), **BUT** `7.0 s` (ultrabook) / `5.5 s` (dusty) transient overshoot > `5.0 s` gate! | **`REJECTED`** (→ revise margin `H10b`) |

**Tally:** **`4 ACCEPTED` (`H3`, `H5`, `H6`, `H7`)**, **`6 REJECTED` (`H1`, `H2`, `H4`, `H8`, `H9`, `H10`)**. Every single rejection surfaced a concrete, actionable engineering requirement.

---

## 5. Detailed Empirical Findings

### 5.1 Experiment 1 — Capability Gap Audit (`reports/exp1_results.json`)
Full breakdown lives in [`HEARTHAV_CAPABILITY_AUDIT.md`](HEARTHAV_CAPABILITY_AUDIT.md). Key facts:
- **Shipped Rescue stack:** `4,382` total LOC (`15` files).
- **Existing unintegrated Rust offline stack:** **`82,616` total LOC (`81` files)** — `18.85×` larger (`hearthboot-guardian`: 5,836; `hearth-rawfs`: 13,770; `hearth-crossview`: 8,340; `hearth-kernel-forensics`: 10,196; `hearth-provenance`: 6,798; `hearth-tpm-attest`: 11,661; `hearth-probe`: 23,959; `hearth-scan-worker`: 2,056).
- **Kernel driver retention in `base.sh`:** `drivers/thermal`, `drivers/hwmon`, `drivers/powercap`, `drivers/acpi`, and `drivers/nvme` are **already retained**, whereas `fs/btrfs`, `fs/xfs`, `fs/ntfs3`, `fs/f2fs`, and `fs/bcachefs` are **stripped**. `drivers/net` is intentionally stripped (keep stripped for air-gap!).

### 5.2 Experiment 2 — ClamAV-First vs. Forensic-First Triage (`reports/exp2_results.json`)

Measured directly on this host's real filesystem and `/var/lib/clamav/` (`main.cvd` `84.95 MiB`, `daily.cld` `82.30 MiB`, `bytecode.cvd` `0.27 MiB`, total **`167.51 MiB`**):

| Engine / Operation | Real Measured Speed | Memory / Startup | Notes |
| :--- | :---: | :---: | :--- |
| **`dpkg` `.md5sums` parse** (`2,952` pkgs, `337,683` paths) | **`372.49 ms`** | Tiny hash map | Covers `1,865/2,131` (`87.52%`) regular files in `/usr/bin`+`/usr/sbin` |
| **Cryptographic MD5+SHA-256 verify** (`400` real files, `18.1 MiB`) | **`255.07 MiB/s`** (`5,635.5 files/s`) | Negligible | **`100.0%` match (`400/400`, `0` mismatches, `1` unreadable)** |
| **`hearthprobe.py` `scan_file`** (`60` real bins, `65.61 MiB`) | **`77.36 MiB/s`** (`mean 14.14 ms`, `p50 5.18 ms`, `p95 68.15 ms`, `max 76.88 ms`) | No DB load | `0/60` (`0.0%`) at `T3`/`T4` (all `T0`); **`4.3×` faster than ClamAV** |
| **`clamscan` cold start** (1 tiny file) | — | **`7.6218 s`**, **`968.03 MiB` `VmHWM`** | Paid **per worker** before any file can be scanned |
| **`clamscan` batch** (`60` real bins, `65.61 MiB`) | **`17.81 MiB/s`** (`61.41 ms/file`) | **`979.22 MiB` `VmHWM`** | `11.3064 s` wall (`3.6846 s` scan-only after `7.6218 s` load) |

**8 GiB Representative Volume Model (`120,000` files / `18.0 GiB`, `62%` `dpkg`-verified, `8%` dedup, `13.5%` ClamAV-last residual candidates = `86.5%` reduction):**

| Architecture | Total Scan Time (s) | `TTFCF` (s) | Speedup vs `M0` | `TTFCF` Speedup | Peak ClamAV RSS (8 GiB / 16 GiB) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`M0` Eager ClamAV-First (Current)** | `5,058.15 s` (~84 min) | `2,532.89 s` (~42 min) | `1.00×` | `1.0×` | `1,936.1 MiB` / `5,808.2 MiB` |
| **`M1` Forensic-First + Py Probe + ClamAV-Last** | `1,287.52 s` (~21 min) | **`8.0 s`** | **`3.93×`** | **`316.6×`** | **`968.0 MiB` / `1,936.1 MiB`** |
| **`M2` Forensic-First + Rust Probe + ClamAV-Last** | **`1,172.99 s`** (~19.5 min) | **`2.5 s`** | **`4.31×`** | **`1,013.2×`** | **`968.0 MiB` / `1,936.1 MiB`** |

> **Honest Scope Note:** `M2`'s `10×` Rust `hearth-probe` speedup over Python is a conservative engineering estimate (Rust binaries were not rebuilt inside this read-only study; full compiled benchmark belongs in Session 11).

### 5.3 Experiment 3 — Offline Stealth Forensics & Benign-Twin Lab (`reports/exp3_results.json`)

Real synthetic `19.96 MiB` GPT disk (`ESP` `2.0 MiB` + `mke2fs` `ext4` `16.0 MiB` with genuine `debugfs rm` unlinked inode & tail-slack bytes past `i_size`, synthetic gzip/cpio initramfs, `dpkg` md5sums, RFC 5737 fixtures, custom harmless `.ndb` signature — **zero EICAR written**):

| Case ID | Class | `R0` (Current Rescue) | `R1` (Proposed) | `R1` Detecting Stage |
| :--- | :---: | :---: | :---: | :--- |
| `T01_ESP_ROGUE_EFI_BOOTKIT` | Threat | Miss | **Caught** | `S1_rawfs_esp` (PE32+ `.efi` + `grub.cfg` downgrade) |
| `T02_GPT_MBR_GAP_CARVE` | Threat | Miss | **Caught** | `S1_rawfs_gpt_gap` (hidden ELF at LBA 100) |
| `T03_EXT4_DELETED_UNALLOCATED` | Threat | Miss | **Caught** | `S2_rawfs_ext4_deleted` (unlinked residual blocks) |
| `T04_EXT4_SLACK_STASH` | Threat | Miss | **Caught** | `S2_rawfs_ext4_slack` (`45 B` nonzero tail slack) |
| `T05_TIMESTOMP_MACB_ANOMALY` | Threat | Miss | **Caught** | `S2_macb_timestomp` (`mtime` backdated 3y) |
| `T06_XATTR_CAP_BACKDOOR` | Threat | Miss | **Caught** | `S2_xattr_audit` (`CAP_SETUID` + encoded `user.*`) |
| `T07_LD_PRELOAD_PERSIST` | Threat | Caught (`HP T4`) | **Caught** | `S5_persistence_graph` + `S6_hearthprobe` |
| `T08_SYSTEMD_GENERATOR_HIJACK` | Threat | Caught (`HP T4`) | **Caught** | `S5_persistence_graph` + `S6_hearthprobe` |
| `T09_DPKG_BINARY_TROJAN` | Threat | Miss | **Caught** | `S4_dpkg_provenance` (MD5 mismatch) |
| `T10_INITRAMFS_SHADOW_INIT` | Threat | Miss | **Caught** | `S3_kernel_forensics` (shadow `/init` → `/sbin/.early`) |
| `T11_BIDI_UNICODE_MASQUERADE` | Threat | Caught (`HP T4`) | **Caught** | `S5_filename_sanitize` (`U+202E`) + `S6_hearthprobe` |
| `T12_POLYGLOT_KNOWN_SIG_RESIDUAL` | Threat | Caught (`ClamAV`) | **Caught** | **`S7_clamav_last`** (sole file sent to ClamAV!) |
| `B01`–`B04` (4 Benign Twins) | Benign | `0/4` FP | **`0/4` FP** | Verified clean (incl. `ping` `cap_net_raw` & zstd entropy) |

**Summary:** `R0 = 4/12 (33.33%)`, `TTFCF = 5.28 ms` vs. **`R1 = 12/12 (100.0%)`, `0.0%` Twin FPR, `TTFCF = 0.13 ms`**, routing only **`1/15` files** to Stage 7 ClamAV-Last.

### 5.4 Experiment 4 — I/O Traversal & Page-Cache Hygiene (`reports/exp4_results.json`)

Measured across **`3,500` real files (`172.88 MiB`)** under `/etc`, `/usr/bin`, `/usr/share/doc` (`82` Tier-A critical files, `53` content-duplicate files = `2.31%` bytes saved):
- **`IO0` (Directory-order naive):** `0.5420 s`, `318.96 MiB/s`, `6,457.4 files/s`, Tier-A complete in **`218.40 ms`**.
- **`IO1` (Inode-sorted + hardlink dedup + `fadvise`):** `0.2011 s`, **`840.22 MiB/s`**, **`17,371.3 files/s`**, `6` hardlinks skipped, Tier-A complete in `201.07 ms`. *(Caveat: partially warmed page cache after `IO0`; cold HDD/SATA gains are typically even larger.)*
- **`IO2` (Tier-prioritized A→B→C + dedup + `fadvise`):** Tier-A complete in **`20.46 ms` (`10.67×` faster than `IO0`!)** *(Total `0.7327 s` due to `POSIX_FADV_DONTNEED` evicting pages between runs—demonstrating the exact trade-off between single-pass eviction and multi-pass re-reading!)*
- **`mincore(2)` live kernel proof:** Temporary `4.0 MiB` file went from **`1,024` resident pages → `0` resident pages (`100.0%` evicted)** immediately after `POSIX_FADV_DONTNEED`.

### 5.5 Experiment 5 — Dual-Domain Hardware Thermal Audit & Control (`reports/exp5_results.json`)

- **Real host firmware sentinel traps (`hwmon`):**
  - `hwmon2/nvme/temp2` (`Sensor 1`): `max_c = 65261.85°C` (`0xFFFF` Kelvin sentinel!), `crit_c = null`
  - `hwmon2/nvme/temp3` (`Sensor 2`): `max_c = 65261.85°C`, `crit_c = null`
  - `hwmon0/acpitz/temp1` & `hwmon5/iwlwifi_1/temp1`: `crit_c = null`
  - Healthy composite limits confirmed: `hwmon1` (`max=79.85°C`, `crit=84.85°C`), `hwmon2` (`max=81.85°C`, `crit=84.85°C`), `coretemp` (`max=crit=100.0°C`).
- **Safe live step calibration (i5-11600K, 3 s idle → 6 s 4-thread SHA-256 → 4 s cool, 0 aborts):**
  - `idle = 40.25°C` ($\sigma = 2.05^\circ\text{C}$) → `burst peak = 56.0°C` ($\Delta T = +15.75^\circ\text{C}$, rise rate **`+2.625°C/s`**) → `cooldown end = 41.0°C`.
  - **Key hardware discovery:** Polling the 3 `hwmon` paths took **`7,271.6 µs` mean (`7,845.0 µs` p95)** — proving NVMe SMART polling should run at **`1–2 s` cadence**, never tight loops!
- **300 s Coupled RC Thermal Simulation Results:**

| Device Profile | Governor | Peak CPU / NVMe (°C) | Over Safe Ceil (s) | HW Throttled (s) | Steady CPU Var (°C²) | Work Units |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Thin-Light Ultrabook** | `T0` Uncontrolled Max | `95.22 / 71.20` | `251.5` | **`87.0`** | `0.03` | `268.9` |
| | `T1` Bang-Bang | `85.31 / 68.00` | `5.5` | `0.0` | `8.85` | `225.9` |
| | **`T2` Dual-Domain PID** | **`84.86 / 66.79`** | **`0.0`** | **`0.0`** | **`0.00`** | **`240.2`** |
| | `T3` Phase-Boost PID | `85.36 / 67.06` | `7.0` | `0.0` | `0.10` | `241.4` |
| **Aged / Dusty Laptop** | `T0` Uncontrolled Max | `95.32 / 78.17` | `256.5` | **`126.0`** | `0.03` | `255.0` |
| | `T1` Bang-Bang | `85.40 / 68.02` | `6.5` | `0.0` | `8.75` | `197.5` |
| | **`T2` Dual-Domain PID** | **`85.18 / 67.09`** | **`5.0`** | **`0.0`** | **`0.00`** | **`212.4`** |
| | `T3` Phase-Boost PID | `85.22 / 67.36` | `5.5` | `0.0` | `0.07` | `213.7` |
| **Desktop (i5-11600K)** | `T0` Uncontrolled Max | `90.88 / 48.59` | `232.5` | `0.0` | `0.19` | `300.0` |
| | `T1` Bang-Bang | `85.10 / 48.52` | `3.5` | `0.0` | `8.97` | `277.5` |
| | **`T2` Dual-Domain PID** | **`83.71 / 48.54`** | **`0.0`** | **`0.0`** | **`0.00`** | **`284.7`** |
| | `T3` Phase-Boost PID | `81.07 / 48.52` | `0.0` | `0.0` | `0.00` | `278.9` |

**Why `T2` wins today & how `H10b` fixes `T3`:** `T2` completely eliminated hardware throttling and oscillation (`0.00 °C²` variance) while completing **`+6.3%` (ultrabook) to `+7.5%` (dusty)** more work than Bang-Bang `T1`. In Session 11, **`H10b`** will tighten `T3`'s setpoint margin from `1.2°C` to `2.5°C` and cap phase-coupling boost at `+8%` (down from `+15%`) so overshoot drops to `0.0 s` while retaining phase-interleaving throughput gains.

---

## 6. Eight Architectural Proposals (`P1`–`P8`)

```mermaid
flowchart TD
    Boot["Boot Trusted Rescue ISO (Air-Gapped · AC Power Check)"] --> Therm["HearthTherm: Sentinel-Sanitized Dual-Domain PID (1-2s sysfs poll)"]
    Boot --> S0["Stage 0: TPM 2.0 Attestation, PCR 11 Latch & efivars Audit"]
    S0 --> S1["Stage 1: Zero-Mount Raw Disk, GPT/MBR Gap, ESP FAT32/PE32+ & LUKS2 Audit"]
    S1 --> S2["Stage 2: Multi-FS Raw Ext4/Btrfs/XFS (JBD2, Deleted, Slack, Xattr, MACB)"]
    S2 --> S3["Stage 3: Kernel Forensics (Initramfs, LKM .ko*, Standalone & Carved eBPF)"]
    S3 --> S4["Stage 4: Multi-Distro Provenance Oracle (dpkg/APT/FDO) + Cross-View V_off vs V_live"]
    S4 --> S5["Stage 5: Persistence Graph, SEAM-03 Chaining & 7 Kill Chains (Tier-A First)"]
    S5 --> S6["Stage 6: Rust hearth-probe Pool (Unverified & Flagged Files · SHA-256 Dedup)"]
    S6 --> S7["Stage 7 (LAZY): Spawn 1-2 ClamAV Workers ONLY for Unflagged Residual Candidates"]
    S7 --> S8["Stage 8: Non-Floodable RFC 8259 Report + Plain-English UX + CMS Encrypted Return"]
    Therm -. "Concurrency + I/O Token Bucket + Phase Pacing" .-> S2
    Therm -. "Thermal Pacing" .-> S6
    Therm -. "Thermal Pacing" .-> S7
```

### Proposal `P1` — Integrate `hearthboot-guardian` into `HearthAV-Rescue-amd64.iso` (8-Stage Pipeline)
Package the existing **`82,616` LOC** zero-unsafe Rust stack (`hearthboot-guardian` + `hearth-scan-worker`) into `rescue.squashfs` and invoke it via `controller.py` as **Stages 0–6**, replacing the current Python-only ClamAV-first loop while preserving `controller.py`'s existing privilege isolation, `ro,noload` safety, and OpenSSL CMS encrypted return slot (`D16`).

### Proposal `P2` — Multi-Filesystem & Raw-Disk Forensic Expansion
Use `hearth-rawfs`'s existing zero-mount **Btrfs** and **XFS** readers (`btrfs.rs`, `xfs.rs`) to remove Rescue's ext4-only lock-in (`controller.py:197`) without widening kernel mount attack surface; optionally evaluate read-only `fs/ntfs3` in Session 11 solely for dual-boot Windows residual scanning. Expose JBD2 dirty-journal warnings, deleted-inode residual carvings, tail-slack anomalies, and MACB timestomp findings as first-class UI sections instead of silent gaps.

### Proposal `P3` — Multi-Distro Cryptographic Provenance Fast-Path
Promote `hearth-provenance` (`dpkg/oracle.rs` + `apt_anchor.rs` + ELF `.note.package`) from a post-scan hint to **Stage 4's primary triage filter**, dropping `~62%–87%` of clean OS binaries from expensive downstream analysis while catching trojanized system binaries (`T09`) immediately. Add read-only RPM SQLite (`rpmdb.sqlite`) and `pacman` `mtree` adapters for Fedora/RHEL/Arch portability, always displaying provenance *alongside* any static hit so legitimate anomalies never cause panic or silent suppression.

### Proposal `P4` — Lazy, Memory-Bounded Stage-7 ClamAV-Last Sweep
Never spawn ClamAV before mounting or during Stages 0–6 (**`0 MiB`** ClamAV RSS during forensic triage!). Only after Stage 6 completes, collect **unflagged, non-provenance-verified residual candidates** (executables, scripts, archives, documents, polyglots), spawn **`1` worker on `<= 8 GiB` RAM` or `2` workers on `>= 16 GiB` RAM** (`engine.c` with Landlock/seccomp/W^X), run the sweep once, record the ClamAV 1.4 LTS nested-review limitation explicitly, and immediately terminate the workers to release memory.

### Proposal `P5` — Single-Pass, Tier-Prioritized I/O & `POSIX_FADV_DONTNEED` Cache Hygiene
Walk Tier-A critical paths (`/boot`, ESP, `/etc/systemd`, `/etc/pam.d`, `/etc/ld.so.preload`, `/etc/cron*`, `/etc/ssh`, `/etc/modprobe.d`) first (`10.67×` faster Tier-A completion in Exp 4), sort bulk reads by `(st_dev, st_ino)`, deduplicate by `(st_dev, st_ino)` AND `SHA-256` before deep analysis, and issue `POSIX_FADV_DONTNEED` strictly *after* all consumers for a file have finished (avoiding the double-read penalty measured between `IO1` and `IO2` in Exp 4!).

### Proposal `P6` — `HearthTherm`: Sentinel-Sanitized Dual-Domain PID Governor
Build a tiny (`< 400` LOC, zero external packages) Python/Rust sysfs governor using Rescue's already-retained `drivers/hwmon`, `drivers/thermal`, and `drivers/powercap`:
- **Mandatory sentinel sanitization:** Discard any threshold outside `[-20°C, 150°C]` (defeating `65,261.85°C` NVMe sentinels!) and default missing limits to conservative ceilings (`CPU: 85°C`, `NVMe: 68°C`).
- **Low-overhead cadence:** Poll NVMe `hwmon` every **`1–2 s`** (reflecting the real `7.27 ms` NVMe SMART poll latency measured in Exp 5) and CPU `coretemp`/`k10temp` every `0.5–1.0 s`.
- **Smooth anti-windup PID + $dT/dt$ (`T2` baseline → `H10b` tuned `T3`):** Modulate active worker count $W(t) \in [1, W_{\max}]$, optional `cpufreq`/duty pacing, and an NVMe read MB/s token bucket with `0.00 °C²` steady variance and explicit emergency pause only if hardware `crit` is approached. Never fail closed into overheating if a sensor disappears—step down conservatively and show a thermal status chip.

### Proposal `P7` — Hardware Root-of-Trust & Firmware Boundary Honesty
Wire `hearth-tpm-attest` + `/sys/firmware/efi/efivars` drift verification into Stage 0 (when TPM/UEFI is present), plan reproducible signed UKI / Secure Boot MOK enrollment to remove the current "disable Secure Boot" requirement, and display an honest **Firmware Boundary Notice** stating that SPI-flash implants (e.g., LoJax) require out-of-band firmware hash verification beyond disk scanning.

### Proposal `P8` — Operator-Safe Progressive UX & Session 11 Formal Verification Roadmap
Upgrade `boot_rescue/rescue/app.py` to stream **live progressive Stage 0–7 findings** (users see critical boot/persistence hits in seconds instead of staring at a progress bar for an hour), add a compact **Thermal Status Strip** (CPU °C, NVMe °C, active governor mode, AC/DC indicator), and preserve strict RFC 8259 / ANSI / BiDi sanitization on every displayed path.

Before graduating any proposal into `HearthAV/`, execute **Session 11 (`research/offline_rescue_v2/`)** inside the air-gapped KVM VM lab following HearthAV Laws 1–7 with **9 quantitative gates (`DEFENSE_METRICS_SPEC.md`)**:
1. **`STR` (Stealth Threat Recall across 30+ unseen L1–L6 vectors):** `>= 99.0%`
2. **`BTFR` (Benign-Twin FPR incl. `fscaps`, zstd, `dpkg` binaries):** `0.0%` uncontextualized alarms
3. **`CVR` (ClamAV Workload Reduction via provenance + dedup):** `>= 75.0%`
4. **`TTFCF` (Time-to-First-Critical-Finding on 8 GiB VM image):** `<= 15 s`
5. **`PEAK_RSS` (Peak Rescue RAM during Stages 0–6 / Stage 7):** `<= 2.5 GiB` / `<= 3.8 GiB` on 8 GiB host
6. **`THERM_OS` (`H10b` Thermal Overshoot & HW Throttle across RC suite):** `0.0 s` hw throttle, `0.0 s` overshoot, var `<= 0.5 °C²`
7. **`SENTINEL_SAFE` (Hostile/corrupt `hwmon` sentinel fuzzing):** `100.0%` sanitized, `0` crashes
8. **`UIINJ` (ANSI/OSC/BiDi/LF/CR/TAB filename sanitization):** `100.0%`
9. **`ZREG` (Zero regression on existing Rescue CMS/isolation/unit tests + `gen_docs.py --check` EXIT `0`).**

Plus a **read-only Independent Red-Team Wargame (Laws 4 & 5)** covering SHA-256-disjoint corrupted ext4/Btrfs/GPT/FAT32 images, decompression bombs, forged `dpkg` status files, spoofed `efivars`, and `hwmon` disconnect/sentinel faults.

---

## 7. Reproducibility & Raw Artifacts

All scripts, JSON outputs, and companion documents live under `research/proposals/offline_rescue_v1/`:
- [`LITERATURE_REVIEW.md`](LITERATURE_REVIEW.md) — 34 peer-reviewed & specification references across 7 pillars
- [`HEARTHAV_CAPABILITY_AUDIT.md`](HEARTHAV_CAPABILITY_AUDIT.md) — Exact LOC, 16-dimension matrix, and `base.sh` driver audit
- [`experiments/exp1_rescue_capability_gap_audit.py`](experiments/exp1_rescue_capability_gap_audit.py) → [`reports/exp1_results.json`](reports/exp1_results.json)
- [`experiments/exp2_clamav_vs_forensic_first_triage.py`](experiments/exp2_clamav_vs_forensic_first_triage.py) → [`reports/exp2_results.json`](reports/exp2_results.json)
- [`experiments/exp3_stealth_forensic_evasion_lab.py`](experiments/exp3_stealth_forensic_evasion_lab.py) → [`reports/exp3_results.json`](reports/exp3_results.json)
- [`experiments/exp4_io_scheduling_and_memory_budget.py`](experiments/exp4_io_scheduling_and_memory_budget.py) → [`reports/exp4_results.json`](reports/exp4_results.json)
- [`experiments/exp5_dual_domain_thermal_control.py`](experiments/exp5_dual_domain_thermal_control.py) → [`reports/exp5_results.json`](reports/exp5_results.json)

Re-run all five experiments offline without modifying `HearthAV/`:
```sh
python3 research/proposals/offline_rescue_v1/experiments/exp1_rescue_capability_gap_audit.py
python3 research/proposals/offline_rescue_v1/experiments/exp2_clamav_vs_forensic_first_triage.py
python3 research/proposals/offline_rescue_v1/experiments/exp3_stealth_forensic_evasion_lab.py
python3 research/proposals/offline_rescue_v1/experiments/exp4_io_scheduling_and_memory_budget.py
python3 research/proposals/offline_rescue_v1/experiments/exp5_dual_domain_thermal_control.py
```
