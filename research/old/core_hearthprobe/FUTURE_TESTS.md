# Future Tests & Validation Roadmap for HearthAV Next-Gen Defense

This document outlines the next-stage scientific testing, adversarial validation, kernel-level verification, and field-rollout experiments recommended to build on Rounds 0–5 of the HearthAV R&D program (summarized in [RESEARCH_REPORT.md](RESEARCH_REPORT.md)).

All tests performed in Rounds 0–5 used inert synthetic fixtures, offline telemetry replay, and read-only sampling of 2,500 real Linux OS files. The test suites below close the remaining gap between laboratory verification and hardened production Linux distribution deployment.

---

## 1. Live Kernel & eBPF LSM Guest Verification (QEMU / KVM)

Closes **H9, H10, H16, H18** from code-level & simulated verification to live kernel execution proof inside `HearthAV/core/bpf/tests/guest.py`:

1. **IA32 Compat Syscall Normalization (`H9` — `sensor.bpf.c`):**
   - Spawn a 32-bit (`-m32`) or `int 0x80` compat test probe in the QEMU guest invoking benign `memfd_create` (`356`) / `userfaultfd` (`374`) / `bpf` (`357`) and verify `sensor.bpf.c` emits canonical ring-buffer events instead of dropping `__USER32_CS` (`0x23`).
   - Verify zero performance regression on normal x86-64 syscalls (`__USER_CS = 0x33`).
2. **TCP Fast Open Strict Egress Enforcement (`H10` — `net_lsm.bpf.c`):**
   - Enable `net.ipv4.tcp_fastopen=3` in the QEMU guest under `Strict` and `Lockdown` firewall profiles.
   - Verify `sendto(fd, buf, len, MSG_FASTOPEN, dst, dstlen)` to an unapproved IP returns `-EPERM` before a SYN+data packet leaves the guest, while established TCP streams and approved zone destinations pass unaffected.
3. **Dual-Holder BPF Link Anchor & 100-Cycle Continuity Stress (`H18`):**
   - Implement and test `hearth-anchor.service` (`BPF_LINK_UPDATE`) across 100 randomized crash (`SIGKILL`), restart, `OOM`, `suspend/resume`, package upgrade, and power-loss cycles across 64 enrolled UIDs.
   - Assert **0 unprotected millisecond windows**, **0 lost denial alerts** (comparing kernel map decision counters vs. delivered user advisories), and **0 false healthy status reports**.
4. **Synchronous Pre-Exec `HearthGate` Staging (`H16`):**
   - Exercise `fanotify` `FAN_OPEN_EXEC_PERM` / BPF LSM pre-exec hold coupled to the Landlock+seccomp `hearth-scan-worker` (now embedding zero-unsafe `hearth-probe`), testing `5 ms` fast-path and `50 ms` hard-ceiling timeouts under 10x concurrent CPU/disk contention and verifying zero deadlocks on PID 1, display managers, and login recovery paths ($\mathcal{E}_{\text{sys}}$).

---

## 2. Large-Scale Multi-Distro Benign Corpus Expansion (50,000+ Files)

Round 5 achieved `0/2,500` real-OS FPR in standalone `hearth-probe-rs v3` (`95%` Clopper-Pearson UCB = `0.1198%`). To tighten the 95% upper confidence bound below **`0.006%`** (`< 6` FPs per `100,000` files) before enabling autonomous T3/T4 containment:

1. **Cross-Distribution System Corpora:**
   - Sample ≥10,000 files each from fresh installations of **Ubuntu/Pop!_OS**, **Debian**, **Fedora**, **Arch Linux**, and **NixOS** (covering glibc + musl, GCC + Clang + Go + Rust + OCaml + Haskell + JVM + Electron + Flatpak + Snap packages).
2. **Developer & Heavy Workstation Corpora:**
   - Test against real-world high-FP-risk benign repositories: Linux kernel source trees, LLVM/GCC test suites, `node_modules` minified bundles, Python virtualenvs (`numpy`, `torch`, `cryptography`, `pwntools`-like benign dev tools), Docker/Podman images, AppImages, and backup archives (`.tar.zst`, `.tar.xz`, `.zip`, `.deb`, `.rpm`).
3. **Zero-Alert Regression Gate:**
   - Gate every future `hearth-probe` rule or ML threshold update on `< 0.01%` FPR across the 50k+ multi-distro corpus and `0` FPs on all critical OS/package binaries ($\mathcal{E}_{\text{sys}}$).

---

## 3. Held-Out Real-World Threat Corpus Evaluation (Air-Gapped Sandbox)

Round 5 validated `75.00%` blind zero-shot TPR on unseen synthetic Wave 4 specimens. To measure true real-world efficacy against historic and novel Linux malware families:

1. **Temporal & Family-Stratified Holdout Benchmark (Strictly Air-Gapped VM, Zero Execution):**
   - Evaluate `hearth-scan-worker` (`hearth-probe` + YARA-X) vs. ClamAV 1.5.5 and commercial baselines on dated, de-duplicated, family-stratified Linux samples from academic/research feeds (e.g., ELF botnets, Mirai/Gafgyt variants, Go/Rust/Nim Linux implants, BPFdoor/Symbiote/eBPF rootkits, PyPI/npm malicious packages, Linux ransomware families, webshells, and cryptominers).
   - Separate evaluation by **family**, **language/runtime** (C/C++, Go, Rust, Nim, Python, Bash, JS, PHP, WASM), **packer/obfuscator**, and **publication date** (strict temporal split to prevent data leakage).
2. **ClamAV vs. `HearthProbe` Differential Analysis:**
   - Measure the exact overlap and unique-catch delta between ClamAV signatures, YARA-X rules, and `hearth-probe` Stages 0–4B, quantifying latency, memory, and unknown-family zero-day catch rate.

---

## 4. Continuous Differential Fuzzing & Adversarial Parser Hardening

`hearth-probe` runs on untrusted bytes inside Landlock+seccomp (`#![forbid(unsafe_code)]`, `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]`). To prove zero panics, zero OOMs, and bounded worst-case CPU on hostile inputs:

1. **Coverage-Guided Rust Fuzzing (`cargo-fuzz` / `libFuzzer`):**
   - Add fuzz targets for each `hearth-probe` stage (`stage0::inspect`, `stage1::deobfuscate`, `stage2::acg`, `stage3::binary`, `stage4_ml::score`) seeded with the 24 Round 5 torture fixtures plus real ELFs, ZIP64s, WASMs, PYCs, ARs, CPIOs, and TARs.
   - Run ≥100M executions per target under AddressSanitizer/UBSan-equivalent Rust debug overflow checks and assert **0 panics, 0 allocations > 64 MiB, and < 25 ms per 1 MiB input**.
2. **Cross-Implementation Differential Fuzzing (Rust vs. Python):**
   - Continuously compare `hearth-probe` (Rust) against `HearthAV/hearthprobe.py` (Python) on mutated corpora to detect parser differentials (e.g., ZIP central-vs-local discrepancies, ELF header edge cases, Unicode normalization mismatches) that an adversary could exploit to slip past one layer.
3. **Adversarial Wave 5+ Red-Team Campaigns:**
   - Target next-generation evasion frontiers:
     - **RISC-V (`EM_RISCV`) & ARM32** raw-syscall slicing alongside x86-64/IA32/ARM64.
     - **Custom LLVM obfuscation passes** (control-flow flattening, opaque predicates, bogus CFG blocks, string encryption via constructor functions).
     - **Polyglot containers** using `zstd`, `7z`, `rar`, `squashfs`/AppImage Type-2, and multi-stream PDF object streams (`/ObjStm` FlateDecode).
     - **Encrypted/password-protected archives** (explicit coverage-gap / staging-hold UX without false clean verdicts).
     - **Cross-file staged payloads** (payload split across two clean-looking files reassembled at runtime — bridging static `hearth-probe` with runtime `hearth-fusion`!).

---

## 5. Runtime `hearth-fusion`, Adaptive ML & Fire-and-Forget Field Pilot

1. **Adversarial Live-Trace Replay for `hearth-fusion`:**
   - Record real multi-day benign developer/desktop eBPF sensor traces (IDE builds, Docker, browsers, Steam, Flatpak, backups, package upgrades) and mix in synthetic APT kill-chains (cross-UID, `io_uring`, `systemd-run`, container escape, slow 12-hour exfil) to validate real-world precision/recall and confirm `hearth-fusion` stays `< 0.5%` CPU and `< 64 MiB` RAM.
2. **Long-Horizon Adaptive ML Poisoning Stress (`adaptive.py`):**
   - Simulate 90-day continuous online learning with realistic diurnal drift (e.g., installing a new compiler or browser) alongside adversarial slow-drip poisoning, verifying that legitimate workflow shifts adapt smoothly while attack manifolds remain rejected.
3. **Opt-In Phased Field Pilot & Accessibility Gate (per `HearthAV/DEFENSE-AUDIT.md`):**
   - Run a 30-day voluntary cohort pilot (`>= 10,000` device-days) tracking mistaken containment rate (target `< 1 / 1,000` device-days at 95% UCB), whole-system CPU impact (target `< 1.7%`), battery impact, and unaided recovery success rate (`>= 95%`, including screen-reader accessibility users) before promoting `T3/T4` autonomous containment to universal default.
