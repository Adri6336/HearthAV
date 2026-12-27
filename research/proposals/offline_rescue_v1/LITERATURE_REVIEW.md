# Literature Review & Architectural Synthesis: Next-Generation Offline Rescue Forensics (`HearthRescue v2`)

**Program:** Pre-Session 11 Scientific Feasibility Study (`research/proposals/offline_rescue_v1/`)  
**Date:** December 27, 2026  
**Scope:** Peer-reviewed digital forensics, firmware/UEFI/TPM security, cross-view rootkit detection, cryptographic provenance triage, static analysis vs. signature engines, storage I/O & live-ISO memory hygiene, and dual-domain CPU/NVMe dynamic thermal management applicable to a **fast, efficient, effective, thermally safe, ClamAV-last Linux offline rescue ISO**.

---

## 1. Ethical Mandate & Scientific Framing

An offline rescue ISO is often a defender's **last honest instrument** after a suspected rootkit, bootkit, supply-chain tamper, or persistent compromise. When the running operating system can no longer be trusted to report on itself, users plug the device into AC power, boot trusted external media, and ask one critical question: *is anything hiding below the OS, in boot firmware, in unallocated disk regions, or inside tampered system packages?*

Classic rescue ISOs fail this mandate when they treat offline scanning as "boot Linux + load ClamAV + run `clamscan` over mounted files." Decades of peer-reviewed security and forensics research establish **seven interconnected scientific pillars** explaining why an effective offline rescue scanner must invert that order—running **raw forensic, firmware, provenance, kernel-artifact, persistence, and multi-stage static analysis first**, and reserving **ClamAV strictly as a memory-bounded, last-step sweep** over residual unverified files—while governing CPU and NVMe temperatures explicitly in a minimal live environment lacking desktop thermal daemons.

---

## 2. Seven-Pillar Literature Survey (34 Verified References)

### 2.1 Cross-View Detection, VMI & the Semantic Gap

1. **Garfinkel, T., & Rosenblum, M. (2003).** *A Virtual Machine Introspection Based Architecture for Intrusion Detection.* Proceedings of the Network and Distributed System Security Symposium (NDSS 2003), pp. 191–206.
   - **Contribution:** Pioneered out-of-band inspection (*Livewire*) from below the untrusted OS and formalized the **semantic gap** between raw bytes (sectors, physical frames) and OS abstractions (files, processes).
   - **Implication for HearthRescue:** Offline raw-disk inspection (`hearth-rawfs`) inherits Livewire's tamper resistance without requiring a live hypervisor, provided it bridges the semantic gap with verified on-disk filesystem parsers.
2. **Wang, Y.-M., Beck, D., Vo, B., Roussev, R., & Verbowski, C. (2005).** *Detecting Stealth Software with Strider GhostBuster.* IEEE/IFIP International Conference on Dependable Systems and Networks (DSN 2005), pp. 368–377 (MSR-TR-2004-127).
   - **Contribution:** Formalized **cross-view diff-based detection** comparing an untrusted live OS view (`V_live`) against a clean offline/low-level view (`V_off`) to expose hidden "ghostware."
   - **Implication:** HearthAV already implements `V_live` ↔ `V_off` triangulation in `hearth-crossview` and `crossview_snap.py`, yet the shipped `HearthAV-Rescue-amd64.iso` does not invoke it.
3. **Petroni, N. L., Jr., Fraser, T., Molina, J., & Arbaugh, W. A. (2004).** *Copilot — A Coprocessor-based Kernel Runtime Integrity Monitor.* 13th USENIX Security Symposium, pp. 179–194.
   - **Contribution:** Established the foundational circularity limitation: a compromised kernel cannot reliably attest to its own integrity.
   - **Implication:** Rescue must verify firmware/disk state from clean boot media and explicitly distinguish USB-booted clean media from host-staged temporary EFI boots.
4. **Jiang, X., Wang, X., & Xu, D. (2007).** *Stealthy Malware Detection through VMM-Based "Out-of-the-Box" Semantic View Reconstruction.* ACM CCS 2007, pp. 128–138.
   - **Contribution:** Demonstrated reconstructing high-level OS views purely from raw data structures defeats in-guest API hooking.
   - **Implication:** Directly motivates pairing zero-mount `hearth-rawfs` inspection with `ro,noload` mounted scans (a dual-view check inside Rescue itself).
5. **Jones, S. T., Arpaci-Dusseau, A. C., & Arpaci-Dusseau, R. H. (2008).** *VMM-Based Hidden Process Detection and Identification using Lycosid.* ACM SIGPLAN/SIGOPS VEE 2008, pp. 91–100.
   - **Contribution:** Showed robust cross-view inference without fragile version-specific offsets.
   - **Implication:** Reinforces keeping offline invariant checks (package digests, boot chain, raw extents) resilient across Linux kernel versions.

### 2.2 Firmware, UEFI Bootkits, Measured Boot & Root-of-Trust

6. **Parno, B., McCune, J. M., & Perrig, A. (2010).** *Bootstrapping Trust in Modern Computers.* IEEE Symposium on Security and Privacy (S&P 2010) / Springer Synthesis Lectures on Information Security, Privacy, and Trust.
   - **Contribution:** Systematized hardware roots of trust, static/dynamic root-of-trust measurement (SRTM/DRTM), and anti-rollback guarantees.
   - **Implication:** Offline Rescue must anchor its own trust (signed UKI / Secure Boot + TPM2 PCR policy) before unlocking LUKS volumes or presenting verdicts.
7. **Halderman, J. A., Schoen, S. D., Heninger, N., Clarkson, W., Paul, W., Calandrino, J. A., Feldman, A. J., Appelbaum, J., & Felten, E. W. (2008).** *Lest We Remember: Cold Boot Attacks on Encryption Keys.* 17th USENIX Security Symposium, pp. 45–60.
   - **Contribution:** Proved DRAM remanence threatens encryption keys after improper shutdown/reboot transitions.
   - **Implication:** Supports Rescue's ephemeral, no-swap, memory-zeroizing session lifecycle and cautions against assuming warm reboots into Rescue are completely clean.
8. **Rutkowska, J. (2009).** *Why Do I Miss My Evil Maid?* Invisible Things Lab.
   - **Contribution:** Demonstrated offline physical tampering against unencrypted `/boot` / initramfs / bootloader stages bypassing full-disk encryption (FDE).
   - **Implication:** Rescue must inspect ESP (`FAT32`), `grub.cfg`/BLS entries, PE32+ `.efi` binaries, and multi-segment initramfs images before trusting disk contents.
9. **ESET Research (2018).** *LoJax: First UEFI Rootkit Found in the Wild, Courtesy of the Sednit Group.* ESET White Paper.
   - **Contribution:** Documented the first wild SPI-flash UEFI DXE implant surviving OS reinstalls and disk replacements.
   - **Implication:** Rescue must clearly report its **epistemic boundary**: disk/ESP scanning detects bootkits like BlackLotus, while SPI flash implants require firmware dump/hash verification or external hardware programmers.
10. **Binarly & Microsoft Security Response Center (2023).** *BlackLotus UEFI Bootkit Analysis (CVE-2022-21894 "Baton Drop").* Microsoft Security Blog & Binarly Technical Advisory.
    - **Contribution:** Showed modern ESP-resident bootkits exploit signed-but-vulnerable bootloaders to bypass Secure Boot, alter `BootOrder`/NVRAM, and disable OS security controls early in boot.
    - **Implication:** Motivates inspecting `/sys/firmware/efi/efivars` (`SecureBoot`, `PK`, `db`, `dbx`, `BootOrder`) alongside ESP PE32+ binaries and kernel command-line flags (`apparmor=0`, `nokaslr`, `lsm=`).
11. **Eclypsium (2020).** *There's a Hole in the Boot (BootHole, CVE-2020-10713).*
    - **Contribution:** Exposed GRUB2 configuration parsing vulnerabilities enabling arbitrary pre-OS code execution on Secure Boot systems.
    - **Implication:** Supports strict static parsing and security-downgrade auditing of `grub.cfg` and BLS loader entries (`hearth-rawfs/src/bootcfg.rs`).
12. **Trusted Computing Group (TCG).** *TPM 2.0 Library Specification (Rev. 01.59) & PC Client Platform Firmware Profile Specification.*
    - **Contribution:** Defines PCR banks 0–7 (firmware, Secure Boot, bootloaders), PCR 11 (UKI/phase latching), NV monotonic counters, and `TPM2_Quote` attestation.
    - **Implication:** Matches HearthAV's `hearth-tpm-attest` crate, which is ready to be integrated into Rescue Stage 0.

### 2.3 Deep Filesystem Forensics, Journals, Slack, Carving & Anti-Forensics

13. **Carrier, B. (2005).** *File System Forensic Analysis.* Addison-Wesley Professional.
    - **Contribution:** Definitive reference on MBR/GPT layouts, FAT/EXT/NTFS on-disk structures, unallocated clusters, inode tables, and metadata forensics.
    - **Implication:** Provides the theoretical blueprint for unifying raw partition parsing with VFS scanning.
14. **Fairbanks, K. D. (2012).** *An Analysis of Ext4 for Digital Forensics.* Digital Investigation, 9(S), S118–S130 (DFRWS 2012).
    - **Contribution:** Detailed ext4 extent trees, 256-byte inodes (`i_crtime`), HTree directories, inline/external xattrs, and JBD2 journal recovery artifacts.
    - **Implication:** Explains precisely what `mount -o ro,noload` hides—dirty journal transactions, unlinked inodes, and file tail slack past `i_size`—all recoverable only via raw-block parsing (`hearth-rawfs`).
15. **Rodeh, O., Bacik, J., & Mason, C. (2013).** *BTRFS: The Linux B-Tree Filesystem.* ACM Transactions on Storage (TOS), 9(3), Article 9.
    - **Contribution:** Documents copy-on-write (CoW) B-tree structures, subvolumes, snapshots, and checksums.
    - **Implication:** Directly guides integrating `hearth-rawfs/src/btrfs.rs` and restoring `fs/btrfs` read-only capability so Fedora/openSUSE/SteamOS users are not excluded from Rescue.
16. **Sweeney, A., Doucette, D., Hu, W., Anderson, C., Nishimoto, M., & Peck, G. (1996).** *Scalability in the XFS File System.* USENIX Annual Technical Conference (ATC 1996), pp. 1–14.
    - **Contribution:** Describes XFS allocation groups, B+tree extents, and journaling.
    - **Implication:** Guides integrating `hearth-rawfs/src/xfs.rs` (RHEL/Alma/Rocky/Fedora Server compatibility).
17. **Thierry, A., & Müller, T. (2022).** *A Systematic Approach to Understanding MACB Timestamps on Unix-like Systems.* FSI: Digital Investigation, 40(S), 301338 (DFRWS EU 2022).
    - **Contribution:** Empirically mapped exact Linux/ext4 nanosecond MACB (`mtime`, `atime`, `ctime`, `crtime`) update semantics across kernel and user space.
    - **Implication:** Enables principled anti-timestomping checks (e.g., `mtime` backdated years before `ctime`/`crtime` or diverging from package install metadata) with low false positives.
18. **Palmbach, D., & Breitinger, F. (2020).** *Artifacts for Detecting Timestamp Manipulation in NTFS on Windows and Their Reliability.* FSI: Digital Investigation, 32(S), 300920 (DFRWS USA 2020).
    - **Contribution:** Demonstrated cross-referencing secondary journaling/metadata artifacts (`$USNjrnl`, event logs, link records) to expose anti-forensic timestomping reliably.
    - **Implication:** Generalizes to Linux ext4 by cross-checking inode MACB against JBD2 journal records and `dpkg`/APT anchor timestamps (`hearth-provenance`).
19. **Garfinkel, S. L. (2007).** *Carving Contiguous and Fragmented Files with Fast Object Validation.* Digital Investigation, 4(S), S2–S12 (DFRWS 2007).
    - **Contribution:** Replaced noisy header/footer regex carving with fast structural object validators that reject false carved hits quickly.
    - **Implication:** Validates HearthAV's `SEAM-01` design: carve candidate ELF/eBPF/PE32+/script blobs from GPT/MBR/unallocated gaps and immediately validate with `hearth-probe` + `hearth-kernel-forensics`.
20. **Pal, A., & Memon, N. (2009).** *The Evolution of File Carving.* IEEE Signal Processing Magazine, 26(2), 59–71.
    - **Contribution:** Surveyed structural, statistical, and content-based carving algorithms and their throughput/precision trade-offs.
    - **Implication:** Guides bounding raw gap/unallocated carving to high-signal executable headers and entropy anomalies to stay fast on multi-TB NVMe drives.

### 2.4 Forensic Triage, Cryptographic Provenance & Linux Stealth Threats

21. **Garfinkel, S. L. (2010).** *Digital Forensics Research: The Next 10 Years.* Digital Investigation, 7(S), S64–S73 (DFRWS 2010).
    - **Contribution:** Warned that exhaustive sector-by-sector/file-by-file scanning fails to scale with storage growth; advocated **triage, known-good hash filtering (NSRL), provenance filtering, and modular composable tooling**.
    - **Implication:** Directly anchors HearthRescue's core thesis: verify known-good software first via local package provenance so deep static/ClamAV engines focus CPU time where threats actually hide.
22. **Cozzi, E., Graziano, M., Fratantonio, Y., & Balzarotti, D. (2018).** *Understanding Linux Malware.* IEEE Symposium on Security and Privacy (S&P 2018), pp. 161–175.
    - **Contribution:** Analyzed 10,548 Linux malware samples, documenting widespread stripping, packing, raw syscall stubs, `LD_PRELOAD`/persistence hijacking, and evasion of static signatures.
    - **Implication:** Explains why signature-first ClamAV misses stealth Linux implants and why `hearth-probe` Stage 3 (zero-symbol ELF/syscall/XOR slicing) + Stage 4 persistence graphs are essential.
23. **NIST National Software Reference Library (NSRL) — RDSv3 Specification.**
    - **Contribution:** Standardized modern SQLite-indexed cryptographic hash sets for rapid known-file reduction in forensic triage.
    - **Implication:** Provides a clean architectural template for compact, offline-bundled baseline hash filters complementing live `dpkg`/`rpm`/`pacman` databases.
24. **Freedesktop.org / systemd ELF Package Metadata Specification (`.note.package`, `NT_FDO_PACKAGING_METADATA = 0xCAFE1A7E`).**
    - **Contribution:** Embeds machine-readable package provenance directly inside compiled ELFs, surviving renames and relocations.
    - **Implication:** Already parsed in `hearth-provenance/src/elf.rs`, closing blind spots when attackers copy or rename legitimate binaries.
25. **Roussev, V. (2010).** *Data Fingerprinting with Similarity Digests (`sdhash`).* Advances in Digital Forensics VI, IFIP AICT 337, pp. 207–226 (DFRWS 2010).
    - **Contribution:** Introduced Bloom-filter similarity digests for identifying slightly mutated/trojanized variants of known binaries and documents.
    - **Implication:** Useful optional Phase-2 enhancement for offline clustering of near-duplicate unowned binaries across compromised directories.
26. **MITRE ATT&CK® Enterprise Matrix (Linux Techniques: T1542 Pre-OS Boot, T1547 Boot/Logon Autostart, T1574 Hijack Execution Flow, T1036 Masquerading, T1070.006 Timestomp, T1014 Rootkit).**
    - **Contribution:** Shared taxonomy mapping forensic observations to concrete adversary objectives and persistence chains.
    - **Implication:** Enables deterministic kill-chain correlation (`hearthboot-guardian` Stage 4's 7 kill chains) and actionable plain-English explanations for end users.

### 2.5 Signature Engines vs. Multi-Stage Static Analysis

27. **ClamAV / `libclamav` Architecture Documentation (Cisco Talos).**
    - **Contribution:** Signature-first scanning engine combining Aho-Corasick/Boyer-Moore string matching, MD5/SHA-256 hash sets, container unpackers, and bytecode signatures. Standard `main.cvd` + `daily.cld` + `bytecode.cvd` databases expand to **~1.0–1.5 GiB RSS** in memory (`clamd`/worker) and incur multi-second cold-start parsing penalties on every process launch; concurrent reloads briefly double RSS.
    - **Implication:** Empirically confirmed in Experiment 2 (`7.62 s` cold start, `968.03 MiB` peak RSS per worker, `17.81 MiB/s` amortized scan throughput on this host). Spawning *N* eager ClamAV workers before mounting wastes both gigabytes of live RAM and minutes of wall-clock time on clean OS packages.
28. **Souri, A., & Hosseini, R. (2018).** *A State-of-the-Art Survey of Malware Detection Approaches Using Data Mining Techniques.* Human-centric Computing and Information Sciences, 8:3.
    - **Contribution:** Synthesized trade-offs between deterministic signatures (near-zero FPR on known threats, blind to novel/packed implants) and structural/behavioral heuristics (higher novel-threat recall, requires provenance context to control FPR).
    - **Implication:** Confirms **complementarity**: forensic/provenance + `hearth-probe` lead, ClamAV sweeps last for known cross-platform residuals (e.g., Windows/macro payloads resting on Linux disks).

### 2.6 High-Throughput Storage I/O & Live-ISO Memory Hygiene

29. **Linux Kernel `posix_fadvise(2)` & `mincore(2)` Semantics (`POSIX_FADV_SEQUENTIAL`, `POSIX_FADV_DONTNEED`).**
    - **Contribution:** Enables scanners reading terabytes of one-shot data to maximize sequential readahead while immediately releasing clean page-cache pages, preventing RAM exhaustion on diskless SquashFS/tmpfs live ISOs.
    - **Implication:** Experiment 4 verified `100.0%` page eviction (`1,024 → 0` resident pages) via `mincore(2)` on this kernel.
30. **Axboe, J. (2019).** *Efficient IO with `io_uring`.* Linux Kernel Design Note.
    - **Contribution:** Batched asynchronous submission/completion rings eliminate per-file syscall overhead on high-IOPS NVMe SSDs.
    - **Implication:** Candidate future optimization for Stage-2 provenance hashing and raw-disk block reads (note: keep `io_uring` strictly **denied** inside untrusted parser workers via seccomp, allowing it only in the trusted read-only raw I/O dispatcher if adopted).

### 2.7 Dynamic Thermal Management, NAND Physics & Control Theory

31. **Skadron, K., Stan, M. R., Sankaranarayanan, K., Huang, W., Velusamy, S., & Tarjan, D. (2004).** *Temperature-Aware Microarchitecture: Modeling and Implementation (HotSpot).* ACM Transactions on Architecture and Code Optimization (TACO), 1(1), 94–125 (originating in ISCA 2003).
    - **Contribution:** Established RC equivalent-circuit thermal modeling ($C_{\text{th}} \frac{dT}{dt} = P(t) - \frac{T - T_{\text{amb}}}{R_{\text{th}}}$) and control-theoretic **Dynamic Thermal Management (DTM)** showing smooth feedback control avoids abrupt throughput cliffs and thermal oscillation relative to reactive bang-bang throttling.
    - **Implication:** Directly grounds Experiment 5's coupled CPU-NVMe-Chassis RC ODE and `HearthTherm` dual-domain PID + $dT/dt$ feed-forward proposal (`P6`).
32. **Brooks, D., & Martonosi, M. (2001).** *Dynamic Thermal Management for High-Performance Microprocessors.* 7th IEEE International Symposium on High-Performance Computer Architecture (HPCA 2001), pp. 171–182.
    - **Contribution:** Quantified thermal overshoot and latency overhead of reactive emergency-only throttling vs. proactive fetch/frequency control.
    - **Implication:** Explains why relying on hardware `PROCHOT` alone during an hours-long offline scan risks sustained thermal stress and degraded throughput on thin-and-light or dusty laptops.
33. **JEDEC Solid State Technology Association.** *JESD218B: Solid-State Drive (SSD) Requirements and Endurance Test Method.*
    - **Contribution:** Codifies Arrhenius-governed NAND flash charge-trap retention degradation at elevated operating and storage temperatures; sustained high controller/NAND heat accelerates bit error rates and wear.
    - **Implication:** Establishes that offline Rescue scans—even when plugged into AC power—must protect **both** CPU silicon **and** NVMe/SATA SSD composite temperatures ($\le 68^\circ\text{C}$ operational target vs. typical $79.85$–$84.85^\circ\text{C}$ hardware warning/critical trips observed live in Experiment 5).
34. **NVM Express, Inc.** *NVM Express Base Specification 2.0 — Host Controlled Thermal Management (HCTM) & SMART Log Page (0x02).* & **Linux Kernel Thermal Framework / `thermald` / Intel RAPL.**
    - **Contribution:** Standardizes Composite Temperature, Warning/Critical thresholds (`WCTEMP`/`CCTEMP`), and `0xFFFF` Kelvin ("not implemented/unsupported") sentinel reporting in NVMe sensor attributes—which Linux `hwmon` renders literally as **`65,261.85°C`** (confirmed live on `hwmon2/nvme/temp2_max` and `temp3_max` in Experiment 5!).
    - **Implication:** Any thermal governor in Rescue **must** sanitize sensor limits to plausible bounds (`[-20°C, 150°C]`) and fall back to safe conservative ceilings (`CPU 85°C`, `NVMe 68°C`), and poll NVMe `hwmon` at modest cadence (`1–2 s`), since Experiment 5 measured `7.37 ms` mean poll overhead per cycle.

---

## 3. Synthesis: Core Design Principles Derived from the Literature

1. **Invert the Pipeline (Forensic-First, ClamAV-Last):** Lead with firmware/boot/rawfs/kernel/provenance/persistence/static analysis; sweep ClamAV strictly last on residual unverified candidates.
2. **Bridge the Semantic Gap Safely:** Pair zero-mount raw-disk parsing (`hearth-rawfs`) with strictly `ro,noload,nosuid,nodev,noexec` VFS inspection and cross-view triangulation (`V_live` vs `V_off` vs `V_pkg`).
3. **Never Trust a Single View or Uncontextualized Score:** Present static heuristics alongside cryptographic provenance (`dpkg`/FDO/OpenPGP) and exact epistemic coverage gaps.
4. **Sanitize Hardware Telemetry Before Acting on It:** Real commodity NVMe firmware emits `65,261.85°C` sentinel values and omits `crit` thresholds; smooth dual-domain PID + $dT/dt$ feed-forward outperforms both uncontrolled max-concurrency and oscillating bang-bang pausing.
5. **Preserve Zero-Regression Isolation:** Every parser and engine handling untrusted disk bytes remains unprivileged, `#![forbid(unsafe_code)]` or Landlock+seccomp+W^X confined, with `io_uring`/network strictly denied inside worker sandboxes.
