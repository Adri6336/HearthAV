# HearthMem v1 (Session 5) — Quantitative Live Memory Inspection & Battery-Efficiency Metrics Specification

**Branch:** `research/memory-inspector-v1` (branched cleanly from `main`)  
**Scope:** Designing, ablating, adversarial-hardening, and graduating a novel, effective, efficient, and battery-optimized **live process memory & running-executable inspection engine** (`HearthMem`) for HearthAV (`HearthAV/src/monitoring/`, `HearthAV/src/scanning/`, `HearthAV/src/immune/`, plus eBPF wakeup integration design for `HearthAV/core/bpf/`).  
**Execution Environment:** Ephemeral, air-gapped hardware KVM guest (`hearthav-kvm-testvm:v1`, `Linux 6.8.0-163-generic`, Landlock ABI v4, `-nic none`, default `kernel.yama.ptrace_scope = 1`, unprivileged `uid=1000`).  
**Safety & Hygiene Law (Law 7):** 100% benign synthetic compiled C/ELF and Python live processes using RFC 2606 `*.example` domains, RFC 5737 TEST-NET IPs (`198.51.100.x`/`203.0.113.x`), and non-destructive mock indicators (zero real malware, zero network access, zero host mutation). Production `HearthAV/src/` MUST stay **zero third-party runtime dependencies** (Python 3.10+ stdlib + libc `ctypes` / optional C11 helper).

---

## Dual-Plane Threat & Privilege Model (Honest Real-World Linux Scope)

Linux endpoints operate under two real-world privilege planes; `HearthMem` explicitly measures and supports **both**:
1. **Plane A — Unprivileged Desktop Mode (`yama/ptrace_scope=1`, empty `CapabilityBoundingSet=`):**
   - `process_vm_readv` and `/proc/<pid>/mem` return `EPERM` on non-child siblings.
   - Available primitives (empirically verified on Linux 6.8 KVM): `/proc/<pid>/exe` (readable even for deleted & `memfd:` siblings!), `/proc/<pid>/maps`, `/proc/<pid>/smaps` (`Anonymous`, `Rss`, `Private_Dirty`, `Swap`, `VmFlags`), `/proc/<pid>/pagemap` (bits 63 `present`, 62 `swapped`, 61 `file`, 55 `soft-dirty`), `/proc/<pid>/fd`, `/proc/<pid>/stat`, `/proc/<pid>/wchan`.
2. **Plane B — Direct / Privileged Memory-Read Mode (Descendants, `ptrace_scope=0`, `PR_SET_PTRACER`, or Confined `CAP_SYS_PTRACE`-Only Read-Only Worker):**
   - Full Tier 0 + Tier 1 (`process_vm_readv` batched scatter-gather, zero `SIGSTOP`, resident-only) + Tier 2 (disk-vs-memory `.text` byte-diff, GOT/PLT target verification, in-memory `HearthProbe` Stage 1–3 bridge, JIT-vs-shellcode structural discriminator, privacy-preserving AI-APT interpreter memory scanner).

---

## The Eight Pertinent Quantitative Evaluation Metrics

### 1. Live In-Memory Threat Recall (`IMTR` — `in_memory_threat_recall_pct`)
- **Purpose:** Measures live detection of **10 real-process Linux in-memory threat archetypes** executing as actual compiled ELF/C and Python processes inside the air-gapped Linux 6.8 KVM guest:
  1. `T1_RUNNING_MALICIOUS_ELF`: Running on-disk ELF carrying Stage 3 raw-syscall + XOR-cribbed indicators (never scanned by Downloads watcher).
  2. `T2_MEMFD_FILELESS_ELF`: Pure RAM-resident ELF executed via `memfd_create()` + `/proc/self/fd/<fd>` (zero bytes on disk).
  3. `T3_DELETED_UNLINKED_ELF`: ELF running after `unlink()` of its on-disk path (`/proc/<pid>/exe` ends in `(deleted)`).
  4. `T4_COW_TEXT_INLINE_PATCH`: Clean on-disk ELF whose `.text` (`r-xp`) is patched in-place (`mprotect(RWX) → patch → mprotect(RX)`), restoring W^X!
  5. `T5_WX_TWO_STEP_SHELLCODE`: W^X-compliant `mmap(RW) → write raw x86-64 syscall shellcode → mprotect(RX)` (zero `rwxp` mappings!).
  6. `T6_REFLECTIVE_ELF_HEADERLESS`: Reflective / `SHELF`-style ELF mapped into anonymous executable RAM—including **zeroed `\x7fELF` magic** variants!
  7. `T7_UNPACKED_IN_RAM_CRYPTER`: Clean-on-disk stub ELF that XOR-decrypts an offensive payload into private anonymous executable RAM at runtime.
  8. `T8_GOT_PLT_SO_HIJACK`: Legitimate process with either a rogue `/tmp` shared library `.so` OR a `.got.plt` function pointer overwritten to point into an anonymous executable trampoline.
  9. `T9_SLEEP_OBFUSCATION_FLIP`: Linux Gargoyle/Ekko-style implant flipping its anonymous code VMA `r-xp ↔ rw-p` with XOR encryption between ticks.
  10. `T10_AI_APT_FILELESS_AGENT`: Autonomous AI-APT / agentic fileless implant running inside `python3` with covert in-memory staged loader / credential-harvest + MCP/tool-hijack + C2 exfiltration payload in anonymous RAM (zero script on disk).
- **Formula:** `100 * detected_live_threats / total_live_threats` (requiring accurate threat verdict & non-empty rule attribution).
- **Target:** `in_memory_threat_recall_pct >= 96.0%` (stretch `100.0%`).

### 2. Minimal-Pair Benign-Twin False Positive Rate (`BTFR` — `benign_twin_fpr_pct`)
- **Purpose (Law 6):** Proves recall is NOT achieved by flagging normal Linux runtimes, JITs, FFI closures, `tmpfs` binaries, shared memory, or AI developer tools:
  1. `B1_SYSTEM_CLEAN_ELFS`: Clean `/bin/bash`, `/usr/bin/python3`, and clean compiled C ELFs running from both disk AND `tmpfs` (`/tmp` where `Private_Dirty > 0` while `Anonymous == 0`!).
  2. `B2_LIBFFI_CTYPES_RWX`: Real `python3` allocating genuine `libffi` anonymous `rwxp` closures via `ctypes.CFUNCTYPE`.
  3. `B3_BENIGN_JIT_WX_ENGINE`: Real C process allocating anonymous `RW`, emitting pure arithmetic/indirect-call JIT code calling a file-backed helper, and flipping `mprotect(RX)` (minimal-pair twin of `T5`!).
  4. `B4_HIGH_ENTROPY_CRYPTO_RW`: Real process holding high-entropy encrypted/compressed buffers in `rw-p` heap/anonymous memory (never executable).
  5. `B5_BENIGN_MEMFD_SHM_IPC`: Real `memfd_create()` mapped `rw-s`/`rw-p` (non-executable IPC buffer, e.g. Wayland/PipeWire/Chromium).
  6. `B6_DLOPEN_STD_LIBS`: Real process dynamically loading legitimate system `.so` libraries (`libm.so.6`, `libz.so.1`) and performing normal RELRO `mprotect(RO)` hardening.
  7. `B7_BENIGN_TEXT_DATA_STRINGS`: Real ELF/Python process containing benign documentation strings (`"curl"`, `"ssh"`, `"mcp"`, `"/etc/passwd"` in prose) without covert execution/exfil chains.
  8. `B8_BUSY_WORKER_CHURN`: Multi-threaded high-allocation benign worker allocating/freeing anonymous `rw-p` pages rapidly across ticks.
- **Formula:** `100 * false_positive_benign_processes / total_benign_processes` (lower is better).
- **Target:** `benign_twin_fpr_pct <= 1.0%` (stretch `0.0%`).

### 3. Stealth, Evasion & Dual-Plane Resilience (`EVSR` — `evasion_stealth_resilience_pct`)
- **Purpose:** Evaluates harder evasion & real-world Linux deployment realities:
  - Plane A (unprivileged non-child sibling under `yama/ptrace_scope=1`): Must still catch `T1` (running ELF), `T2` (`memfd:` exe), `T3` (deleted exe), `T4` (CoW `.text` patch even after restoring original byte!), `T8` (rogue `/tmp` `.so`), and `T9` (sleep-obfuscation `r-xp ↔ rw-p` VMA flip) with ZERO `CAP_SYS_PTRACE`!
  - Plane B (`process_vm_readv`): Must catch headerless reflective ELF (`\x7fELF` erased), W^X `RW→RX` shellcode inside a `libffi`-loaded process (JIT masquerade!), multi-page scattered payloads, and dormant XOR-encrypted sleep phases!
- **Formula:** `100 * passed_stealth_checks / total_stealth_checks`.
- **Target:** `evasion_stealth_resilience_pct >= 95.0%`.

### 4. Code Integrity & Forensic Attribution Fidelity (`CIFA` — `code_integrity_fidelity_pct`)
- **Purpose:** Verifies that detections produce **exact, auditable, low-noise forensic evidence** (not vague generic warnings):
  - Exact 4 KiB CoW-tampered page offset localization via `/proc/<pid>/pagemap` (`present=1 && file=0`).
  - Exact disk-vs-memory `.text` byte divergence count (`diff_bytes > 0`) on modified code pages.
  - Exact GOT/PLT hijacked slot detection pointing outside file-backed `r-xp` libraries.
  - Exact MITRE ATT&CK technique tags (`T1055`, `T1620`, `T1027`, `T1574.006`, `T1059`) and structured non-raw-memory explanation summaries.
- **Formula:** `100 * passed_fidelity_assertions / total_fidelity_assertions`.
- **Target:** `code_integrity_fidelity_pct >= 95.0%`.

### 5. Battery, DRAM Bandwidth & Energy Efficiency Score (`BEEP` — `battery_energy_efficiency_pct`)
- **Purpose:** Measures true laptop battery impact inside KVM on a **realistic 100-process Linux desktop workload** (`94` quiescent/routine processes + `6` active/mutating processes, simulated over `1` battery hour = `600` economy ticks @ `6 s` cadence, extrapolated cleanly from exact KVM measurements over `50` live ticks = `5,000` process-ticks):
  - **Horowitz (2014) ISSCC Hardware Energy Physics Model:**
    $$E_{\text{tick}} = B_{\text{dram\_read}} \cdot 80\text{ pJ/B} + B_{\text{sram\_meta}} \cdot 0.625\text{ pJ/B} + N_{\text{syscalls}} \cdot 1.5\text{ }\mu\text{J} + N_{\text{swap\_in}} \cdot 50\text{ mJ} + t_{\text{cpu}} \cdot P_{\text{core\_active}}$$
    where $B_{\text{dram\_read}}$ is exact bytes read via `process_vm_readv` / `/proc/<pid>/mem` / `/proc/<pid>/exe`, $B_{\text{sram\_meta}}$ is cached metadata lookups (`5 pJ / 8 B`), $N_{\text{syscalls}}$ is measured kernel crossings, $N_{\text{swap\_in}}$ is pages read whose `pagemap` `swapped == 1` (`0` enforced!), and $P_{\text{core\_active}} = 3.5\text{ W}$ (typical modern ultrabook single-core active power delta over C6/C8 idle).
  - **Sub-Metrics:**
    1. `dram_skip_pct`: Percentage of quiescent process-ticks performing **0 bytes** of payload DRAM reads (target `>= 90.0%`).
    2. `energy_reduction_vs_bruteforce`: Ratio $E_{\text{M1\_bruteforce}} / E_{\text{model}}$ (target `>= 25×`).
    3. `cpu_duty_pct`: KVM measured CPU time / wall-clock simulated hour (target `<= 0.25%` of 1 core!).
    4. `swap_in_violations`: Strictly **`0`** (resident-only `pagemap`/`Rss` gate).
- **Formula (`BEEP` $\in [0, 100]$):**
  `0.35 * min(100, dram_skip_pct / 0.90) + 0.30 * min(100, 100 * (E_ref_bruteforce / max(E_model, 0.01)) / 25.0) + 0.20 * max(0, 100 * (1 - cpu_duty_pct / 1.0)) + 0.15 * (100.0 if swap_in_violations == 0 else 0.0)`.
- **Target:** `battery_energy_efficiency_pct >= 90.0%`, `dram_skip_pct >= 90.0%`, `cpu_duty_pct <= 0.25%`, `swap_in_violations = 0`.

### 6. Non-Disruption, Privacy & TOCTOU Safety (`NDPS` — `non_disruption_privacy_safety_pct`)
- **Purpose (`DEVELOPMENT.md` A.3, A.6 & Pagani-Balzarotti 2019):**
  - Zero `SIGSTOP` / `ptrace(PTRACE_ATTACH)` target pauses (`sigstop_count == 0`).
  - Zero target process crashes or exit-code perturbations.
  - **Canary Privacy Audit:** Plant synthetic sensitive strings (`HEARTH_CANARY_API_KEY_9f8a7b6c`, `-----BEGIN OPENSSH PRIVATE KEY-----`) in target heap/stack memory; verify **0 bytes** of canary secrets EVER appear in findings, explanations, serialized JSON, or logs!
  - **TOCTOU PID-Reuse Pinning:** Verify `(pid, start_boottime, exe_inode)` re-validation rejects stale observations when a process exits or `exec`s mid-scan.
  - **Honest Yama Degradation:** Never crash, hang, or emit false-clean certainty when `process_vm_readv` returns `EPERM`; record explicit `mem_read_mode = "tier0_unprivileged"` telemetry!
- **Target:** `non_disruption_privacy_safety_pct = 100.0%`.

### 7. Adversarial Memory-Bomb Fuzzing & Tail-Latency SLA (`FRLA` — `fuzz_latency_resilience_pct`, `scan_p99_ms`)
- **Purpose (Law 6):**
  - **Adversarial Stress Probes in Live KVM:**
    1. **100 GiB Sparse `PROT_NONE`/`MAP_NORESERVE` VMA Bomb:** Must complete in `< 25 ms` without OOM or touching non-resident pages!
    2. **2,000-VMA Fragmented Process:** Alternating `mmap` / `mprotect` regions testing bounded VMA-cap and O(N) parsing.
    3. **Rapidly Vanishing PID Storm:** Short-lived processes exiting mid-`/proc` read (zero unhandled exceptions!).
    4. **Hostile Fake ELF Header / Truncated `smaps` / Non-UTF8 Path Fuzzing:** 100+ malformed `maps`/`smaps`/`pagemap`/ELF-in-RAM byte inputs.
    5. **Run-to-Run Determinism:** Identical verdicts on repeated static/live captures.
- **Target:** `fuzz_latency_resilience_pct = 100.0%` AND `scan_p99_ms <= 25.0`.

### 8. Production Zero-Regression & Engineering Contract Gate (`ZREG` — `zero_regression_pct`)
- **Purpose (`DEVELOPMENT.md` & `AGENTS.md`):**
  - `python3 HearthAV/tools/gen_docs.py --check` exits `0` (0 drift, 0 cycles, 0 unclassified files, 100% docstrings, `<= 2,000` LOC Python modules, `< 300` LOC functions, `0` broken links).
  - Registered across `subsystems.json`, `guard.py`, `recovery.py`, `build-setup.py`, `test_source_bundle.py`.
  - 100% pass across all new memory-inspector unit tests + existing monitoring/scanning/immune/docs/setup suites.
- **Target:** `zero_regression_pct = 100.0%`.

---

## Composite Headline Score (`overall_mem_score_pct`)

```text
overall_mem_score_pct = mean(
    in_memory_threat_recall_pct,
    100.0 - benign_twin_fpr_pct,
    evasion_stealth_resilience_pct,
    code_integrity_fidelity_pct,
    battery_energy_efficiency_pct,
    non_disruption_privacy_safety_pct,
    fuzz_latency_resilience_pct,
    zero_regression_pct,
)
```

Every hypothesis (`H1`–`H_n`) is accepted **ONLY** if it meets its explicit numeric acceptance criteria, preserves `non_disruption_privacy_safety_pct == 100.0%`, `swap_in_violations == 0`, and `zero_regression_pct == 100.0%`, and survives Independent Red-Team Law 4/5 verification!
