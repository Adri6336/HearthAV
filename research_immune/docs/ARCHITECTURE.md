# HearthImmune — System Architecture Specification

**Document ID:** `HI-ARCH-001`  
**Program:** HearthAV Research Program 5 — HearthImmune (Automated Linux Computer Immune System)  
**Branch:** `immune/charter-arch`  
**Status:** Round 0 Authoritative Architecture Baseline  
**Date:** December 20, 2026  

---

## 1. Purpose & Core Safety Invariants

**HearthImmune** extends HearthAV from pre-execution scanning and narrow `~/Downloads` 5-second pauses (`HearthAV/response.py`) into a **non-destructive, locally executed, zero-cloud, zero-telemetry automated computer immune system** for Linux desktops and workstations.

Every module in HearthImmune is bound by six **non-negotiable safety invariants** aligned with HearthAV (`preferences.py`, `response.py`, `vault.py`, `ledger.py`, `setup_desktop.py`):

| # | Invariant | Engineering Enforcement |
| :-: | :--- | :--- |
| **I1** | **Zero OS Lockouts ($\mathcal{E}_{\text{sys}}$ Immunity)** | Critical OS processes, kernel threads, display/login managers, and HearthAV's own daemons are statically and dynamically excluded in **both** C11 (`libhi_core.so`) and Python (`hearth_immune_reflex.py`). They can **never** be throttled, frozen, or killed. |
| **I2** | **Fail-Closed Authorization** | Missing, unreadable, or ledger-unverified preferences (`HearthAV/preferences.py`) NEVER authorize autonomous `M2–M4` actions. No paths, shell commands, callbacks, or rule code are ever stored in preferences. |
| **I3** | **Hard Kernel Trust Boundary** | Live self-healing is permitted **only** at `L0–L2` (clean kernel/boot attested). Any `L3` (kernel/eBPF/LKM/`initramfs`) or `L4` (UEFI/firmware) indicator immediately halts live healing, maintains containment, and escalates to `M5` (offline rescue handoff). **False Clean Rate MUST be `0.0%`.** |
| **I4** | **Reversible Mutation with Pre-Committed Proof** | Before mutating or reverting any user file or persistence config, a private `0700` vault stores the pre-heal and post-heal artifact hashes and commits a SHA-256 `RestoreProof` to the hash-chained audit ledger (`HearthAV/vault.py` & `ledger.py` semantics), guaranteeing 100% 1-click Undo fidelity. |
| **I5** | **Symlink & TOCTOU Immunity, Zero Shell** | All native file operations use `openat2(RESOLVE_NO_SYMLINKS)` (with component-wise `O_NOFOLLOW | O_DIRECTORY` fallback), `pidfd_open`/`pidfd_send_signal`, `fsync` + atomic rename, and **zero shell invocations** (`system()`, `popen()`, `sh -c` are forbidden). |
| **I6** | **Dual-Mode Sandbox & Production Portability** | All system root paths (`home_root`, `sys_root`, `proc_root`, `cgroup_root`, `vault_dir`, `shadow_dir`) are dependency-injected at construction. R&D and verification tests run strictly inside ephemeral `tempfile.TemporaryDirectory` sandboxes with **zero live malware** and **zero host mutation**. |

---

## 2. Formal `L0–L4` Trust Boundary State Machine

Live remediation obeys the **Fundamental Invariant of Layered Trust**: *a compromised layer can only be healed from a strictly more trusted, uncompromised layer.*

### 2.1 Trust Level Definitions

| Level | Name | Compromise Scope | Live Heal Allowed? | Mandatory Terminal Action |
| :-: | :--- | :--- | :-: | :--- |
| **L0** | **Isolated Pre-Exec / Transient** | Single unprivileged process or staged artifact; zero persistence and zero user-file mutation. | **Yes (Auto)** | `M2` freeze → `M3` atomic eviction + vault quarantine → `Verify`. |
| **L1** | **User-Space Account Breach** | Unprivileged lineage (`uid >= 1000`) mutating user files (e.g., ransomware) and/or L1 user persistence surfaces (XDG, `~/.bashrc`, `~/.ssh`, systemd user units, D-Bus, `.pth`, git hooks, browser native messaging). | **Yes (Auto)** | `M2` stasis → `M3` eviction → `M4` taint-scoped shadow/CoW rollback + surgical persistence diff-revert + baseline rollback → `Verify`. |
| **L2** | **Privileged User-Space (`uid=0`), Clean Kernel** | System-level persistence (`/etc/systemd/system`, `/etc/cron.*`, `/etc/ld.so.preload`, PAM, `udev`, APT/RPM hooks, `chattr +i` traps) or tampered system package binary — **provided** kernel/eBPF/LKM/boot cross-view audit is strictly clean. | **Conditional (Integrity Proof Required)** | `M2` stasis → `M3` eviction → `M4` strip `chattr +i`, surgical revert, signed package integrity check/reinstall → `Verify` + mandatory post-reboot audit. If *any* residual or integrity ambiguity persists → escalate to `L3`/`M5`. |
| **L3** | **Kernel / eBPF / LKM / `initramfs` Taint** | Unauthorized eBPF program/link/pinned object, unauthorized LKM or `/proc/modules` vs `/sys/module` mismatch, `/proc` hidden-PID cross-view discrepancy, tampered `/boot/vmlinuz` or `initrd.img`, or tampered package verifier DB. | **NO (Prohibited)** | **Hard Circuit Breaker → `M5`**. Keep containment active, preserve volatile forensics, emit `M5EscalationManifest`, hand off to **HearthAV Offline/Rescue**. Never emit `CLEAN`. |
| **L4** | **Bootloader / UEFI / Firmware Taint** | Tampered ESP (`/boot/efi`), unsigned GRUB/shim, PCR 0–7 attestation failure, or firmware/SPI compromise. | **NO (Prohibited)** | **Hard Circuit Breaker → `M5` (Offline Extraction + Reflash/Reprovision)**. |

### 2.2 Formal Trust Boundary FSM

```mermaid
stateDiagram-v2
    [*] --> L0: Threat signal on unprivileged process
    L0 --> L1: User file mutation OR L1 persistence touched
    L0 --> L2: uid=0 mutation OR L2 system surface touched
    L1 --> L2: Privilege escalation OR L2 surface touched
    L0 --> L3: Kernel/eBPF/LKM/initramfs/cross-view anomaly
    L1 --> L3: Kernel/eBPF/LKM/initramfs/cross-view anomaly
    L2 --> L3: Kernel/eBPF/LKM/boot/pkg-DB anomaly OR post-heal residual
    L3 --> L4: ESP/UEFI/PCR 0-7/firmware mismatch

    state "Live-Healable Domain (L0-L2)" as Healable {
        L0
        L1
        L2
    }

    state "Non-Healable Domain (L3-L4) — Monotonic Latch" as Escalated {
        L3
        L4
    }

    L3 --> [*]: M5 Offline Rescue Handoff (No Live Clean)
    L4 --> [*]: M5 Offline Rescue + Reflash (No Live Clean)
```

**Monotonicity Invariant:** Within an incident lifecycle, `trust_level` is strictly **non-decreasing** ($L_{\text{next}} \ge L_{\text{curr}}$). Once an incident latches into `L3` or `L4`, **no user-space signal or retry can downgrade it back to `L0–L2`**. Only an independently booted offline verification (HearthAV Rescue) clears the latch.

---

## 3. Formal `M0–M5` Homeostatic Response Ladder

Inspired by Process Homeostasis (`pH`), Taser, and HearthAV's `response.py`, HearthImmune replaces binary "ignore vs. `SIGKILL`" with a six-level graduated control loop:

```mermaid
stateDiagram-v2
    [*] --> M0: Normal execution / E_sys excluded
    M0 --> M1: Soft anomaly (score >= T1, non-E_sys)
    M1 --> M0: Adaptive scan benign (unthrottle + tolerance cache)
    M1 --> M2: Corroborated burst / shadow pressure / decoy hit (score >= T2)
    M0 --> M2: High-confidence innate trigger (canary / mass entropy)
    M2 --> M0: Human override OR dual-check benign (thaw / SIGCONT)
    M2 --> M3: Dual-corroborated threat (L0-L2) AND breaker CLOSED
    M2 --> M5: Trust boundary == L3/L4 OR breaker OPEN w/ L3
    M3 --> M4: Atomic eviction verified (populated==0) AND mutations > 0
    M3 --> Verify: Atomic eviction verified AND mutations == 0
    M4 --> Verify: Shadow rollback + persistence revert + baseline rollback
    Verify --> M0: ALL checks PASS (Verified Clean + Undo Receipt)
    Verify --> M5: Residual survivor / L2 failure / L3 anomaly (NEVER Clean)
```

### 3.1 Ladder Semantics & Timing Guarantees

| State | Name | Kernel / OS Mechanism | Reversibility | Target Latency | Corroboration Required |
| :-: | :--- | :--- | :--- | :--- | :--- |
| **M0** | **Observe / Allow** | Passive telemetry; $\mathcal{E}_{\text{sys}}$ unconditionally stays in `M0`. | N/A | `< 10 µs` | None |
| **M1** | **Homeostatic Throttle (`pH`)** | Cgroup v2 `cpu.max` (`5000 100000` = 5% quota) & `io.max` throttle; unprivileged fallback: `pidfd` bounded duty-cycle damping (`SIGSTOP`/`SIGCONT` pulse) + `setpriority(PRIO_PROCESS, +19)`. | **100% Reversible** (instant unthrottle) | `< 2 ms` p95 | Single innate anomaly signal |
| **M2** | **Reversible Stasis** | Cgroup v2 `cgroup.freeze = 1` (plus optional BPF-LSM/`nftables` egress drop); unprivileged fallback: `pidfd_open` + `pidfd_send_signal(SIGSTOP)` across full descendant tree. Captures volatile `/proc` evidence while frozen. | **100% Reversible** (`cgroup.freeze = 0` or `SIGCONT`; RRSR `>= 99%`) | **`<= 5.0 ms` p95** | Corroborated trigger (canary, entropy burst, shadow-ring pressure, or `M1` escalation) |
| **M3** | **Surgical Eviction** | Snapshot `/proc/<pid>/{exe,cmdline,fd,maps,status}` → atomic `cgroup.kill = 1` (Linux 5.14+) OR anti-respawn iterative stop-all-until-quiescent → kill-all via `pidfd_send_signal(SIGKILL)` → verify `populated == 0` → quarantine dropped binary (`0400` in `0700` vault). | Binary quarantined reversibly; process terminated | `< 50 ms` p95 | **Dual corroboration** (two independent detectors or detector + canary/provenance confirmation) + `AutonomyCircuitBreaker` CLOSED + `L <= L2` |
| **M4** | **Surgical Tissue Repair** | Taint-scoped shadow/CoW file rollback + 16-vector hunk-level persistence diff-revert + baseline checkpoint rollback + L2 package integrity repair. Pre-commits SHA-256 `RestoreProof` before any target write. | **100% Reversible** via 1-click `UndoManager` | `<= 500 ms` p95 (L1), `<= 30 s` (L2) | `M3` confirmed complete (`0` survivors) + `L <= L2` |
| **M5** | **Systemic Escalation** | Maintain `M2` freeze & network isolation, freeze baseline learning, write signed `M5EscalationManifest` to state directory, stage HearthAV Offline/Rescue boot notice. | Operator-controlled offline rescue | `< 100 ms` | Any `L3`/`L4` indicator OR post-heal verification failure |

### 3.2 2-Strike Autonomy Circuit Breaker (Anti-Weaponization Guardrail)

To defeat **False-Positive Healer-DoS Weaponization** (Wave 2 attack class `W2-6`):
- The `AutonomyCircuitBreaker` tracks autonomous `M3/M4` executions and operator-undone/false-positive escalations across **distinct, unrelated process lineages** (different root executable hash + parent lineage) within a sliding **600-second (10-minute)** window.
- **Trip Condition:** If `>= 2` distinct unrelated lineages experience false-positive reversals/undos OR `>= 3` distinct unrelated lineages trigger autonomous `M3/M4` within 600 s (unless corroborated by an active canary trip or identical malware family SHA-256), the breaker transitions `CLOSED → OPEN`.
- **Effect when `OPEN`:** `M3` and `M4` autonomous actions are **hard-blocked**; incidents cap at `M2` (reversible stasis + user review notification) and log `circuit_breaker_tripped` to the ledger.
- **Reset:** Explicit operator acknowledgement (`reset_circuit_breaker(actor="user")`) or clean cooldown expiry after verification.

---

## 4. Immutable OS-Safety Exclusion Set ($\mathcal{E}_{\text{sys}}$)

To guarantee **0 OS lockouts across 10,000+ device-days (`H26`)**, $\mathcal{E}_{\text{sys}}$ is enforced as a **defense-in-depth invariant** in **both** `libhi_core.so` (`hi_is_esys_pid()`) and `hearth_immune_reflex.py` (`EsysGuard.is_protected()`).

A target PID $p$ is in $\mathcal{E}_{\text{sys}}$ if **any** of the following five predicates hold:

1. **Reserved & Self/Ancestor PIDs:**
   - $p \le 2$ (`swapper`, PID 1 `init`/`systemd`, PID 2 `kthreadd`).
   - $p \in \{ \text{getpid}(), \text{getppid}() \}$ or any ancestor on the caller's own `PPid` chain up to PID 1.
2. **Kernel Threads:**
   - `/proc/<p>/exe` returns `ENOENT` while `/proc/<p>/cmdline` is empty AND `/proc/<p>/status` shows `Kthread:\t1` (Linux 6.4+) or `PPid:\t2` (child of `kthreadd`) with `VmSize` absent. *(Note: deleted user-space binaries like `/memfd:... (deleted)` HAVE a `VmSize` and `readlink("/proc/<p>/exe")` succeeds, so fileless malware is **NOT** misclassified as a kernel thread!)*
3. **Canonical System Binaries & Daemons (Verified by real `/proc/<p>/exe` path + root ownership):**
   - **Init & System Bus:** `/usr/lib/systemd/systemd*`, `/lib/systemd/systemd*`, `/usr/bin/dbus-daemon`, `/usr/bin/dbus-broker*`, `/usr/lib/systemd/systemd-journald`, `systemd-udevd`, `systemd-logind`, `systemd-resolved`, `systemd-networkd`.
   - **Display, Compositor & Login/Auth:** `/usr/sbin/gdm*`, `/usr/bin/sddm*`, `/usr/sbin/lightdm`, `/usr/bin/greetd`, `/usr/lib/xorg/Xorg`, `/usr/bin/Xwayland`, `/usr/bin/gnome-shell`, `/usr/bin/kwin_wayland`, `/usr/bin/kwin_x11`, `/usr/bin/sway`, `/usr/bin/Hyprland`, `/usr/bin/wayfire`, `/usr/bin/mutter`, `/bin/login`, `/sbin/agetty`, `/usr/sbin/sshd`, `/usr/lib/polkit-1/polkitd`, `/usr/bin/sudo`, `/usr/bin/pkexec`.
   - **HearthAV Self-Protection:** `hearthd`, `hearth-anchor`, `hearth-scan-worker`, `hearthav`, and any binary under `/usr/lib/hearthav/`, `/usr/libexec/hearthav/`, or `~/.local/share/hearthav-desktop/`.
   - **Anti-Spoofing Requirement (Critical for `W2-6`):** $\mathcal{E}_{\text{sys}}$ **NEVER** trusts `/proc/<p>/comm` (`prctl(PR_SET_NAME)`) or `argv[0]` alone! For system daemons, `/proc/<p>/exe` must resolve (via `stat`) to a **root-owned (`uid == 0`), non-world-writable regular file** located in a canonical read-only system prefix (`/usr/bin/`, `/usr/sbin/`, `/usr/lib/`, `/lib/`, `/bin/`, `/sbin/`) and NOT `(deleted)` or `/memfd:`. Thus, malware renaming itself to `systemd` or `gnome-shell` via `prctl(PR_SET_NAME)` from `/tmp` or `/home` is **NOT** granted $\mathcal{E}_{\text{sys}}$ immunity!
4. **Protected Cgroup Slices:**
   - `/init.scope`, `/system.slice/systemd-*.service`, `/system.slice/dbus*.service`, `/system.slice/display-manager.service`, `/system.slice/hearth*.service`.
5. **Fail-Safe Behavior on Protected Cgroups:**
   - If a malicious process shares a protected cgroup (e.g., user session slice containing `gnome-shell`), `M2`/`M3` **MUST NOT** freeze or kill that shared cgroup; it MUST fall back to surgical per-lineage `pidfd` targeting excluding every $\mathcal{E}_{\text{sys}}$ PID in the slice.

---

## 5. Module Architecture & Data Flows

### 5.1 High-Level Component Graph

```mermaid
flowchart LR
    subgraph Native["Native C11 Layer (libhi_core.so)"]
        HC["hi_core.c<br/>openat2/O_NOFOLLOW, pidfd,<br/>cgroup v2, FICLONE/copy_file_range,<br/>fsync+atomic rename, SHA-256, FS_IOC_FLAGS"]
    end

    subgraph Python["Python 3.10+ Stdlib Subsystems (research_immune/src/)"]
        BIND["hi_bindings.py<br/>(ctypes ABI bridge)"]
        REFLEX["hearth_immune_reflex.py<br/>(EsysGuard, M1/M2/M3)"]
        SHADOW["hearth_immune_shadow.py<br/>(CoW + Ext4 Shadow Journal)"]
        PERSIST["hearth_immune_persist.py<br/>(16-Vector Hunk Diff-Reverter)"]
        VERIFY["hearth_immune_verify.py<br/>(Cross-View & L3 Audit)"]
        ENGINE["hearth_immune.py<br/>(ImmuneEngine, CircuitBreaker,<br/>AuditLedger, UndoManager)"]
    end

    subgraph HearthAV["HearthAV Integration Surface"]
        PREF["preferences.py<br/>(Fail-Closed Binding)"]
        LEDGER["ledger.py / vault.py<br/>(Audit & Vault Proofs)"]
        RESCUE["OFFLINE-STARTUP / RESCUE<br/>(M5 Escalation Target)"]
    end

    HC <--> BIND
    BIND --> REFLEX
    BIND --> SHADOW
    BIND --> PERSIST
    BIND --> VERIFY
    ENGINE --> REFLEX
    ENGINE --> SHADOW
    ENGINE --> PERSIST
    ENGINE --> VERIFY
    ENGINE <--> PREF
    ENGINE <--> LEDGER
    ENGINE -- "M5 Manifest" --> RESCUE
```

---

### 5.2 Module 1: `hi_core.c` → `libhi_core.so` (Hardened C11 Native Core)

- **Purpose:** Execute latency-critical and race-sensitive OS operations in compiled, memory-safe C11 without Python GIL/path-race hazards and with zero shell invocations.
- **Hardening Flags:** `-std=c11 -O2 -fPIC -shared -Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong -Wl,-z,relro,-z,now`. Zero dynamic recursion, strictly bounded stack buffers, explicit length checks on all pointer/buffer arguments, clean `errno` → `hi_err_t` mapping.
- **Core Capabilities:**
  1. **Symlink-Safe Resolution (`hi_open_nosymlink`, `hi_stat_nosymlink`):** Uses Linux `SYS_openat2` with `RESOLVE_NO_SYMLINKS` (and `RESOLVE_BENEATH` when confined to a root `dirfd`). On kernels/seccomp policies returning `ENOSYS`, performs an iterative component-by-component `openat(..., O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)` walk validating every segment.
  2. **File Identity & Streaming SHA-256 (`hi_sha256_fd`, `hi_sha256_path`):** Pure C11 FIPS 180-4 SHA-256 over an already-pinned fd (zero OpenSSL dependency, eliminating ABI drift), verifying `st_dev/st_ino/st_size/st_ctime_ns` invariance before and after read.
  3. **Dual-Backend Safe Copy (`hi_copy_file_safe`):** Attempts zero-copy `ioctl(dst_fd, FICLONE, src_fd)` (Btrfs/XFS CoW); on `EOPNOTSUPP`/`EXDEV`/`EINVAL`, falls back to Linux `copy_file_range()` loop, and if `EXDEV`/`ENOSYS`, bounded 64 KiB `read`/`write` loop; computes streaming SHA-256 during copy, enforces `max_bytes` cap, and calls `fsync(dst_fd)`.
  4. **Atomic File Replacement (`hi_atomic_replace_file`):** Writes content to a private `O_CREAT | O_EXCL | O_NOFOLLOW` temp file in the pinned parent `dirfd`, applies mode, calls `fsync(tmp_fd)`, verifies target `lstat` is not a symlink (and matches optional expected `(dev, ino)` stamp), atomically calls `renameat()` onto target, and `fsync()`s parent `dirfd`.
  5. **Attribute & Permission Trap Clearing (`hi_clear_immutable_fd`):** Queries `FS_IOC_GETFLAGS` on a pinned non-symlink fd and clears `FS_IMMUTABLE_FL | FS_APPEND_FL` via `FS_IOC_SETFLAGS` when permitted (returns `HI_ERR_PERM` cleanly when unprivileged so Python layer can escalate or report L2 requirement).
  6. **Native $\mathcal{E}_{\text{sys}}$ Check (`hi_is_esys_pid`):** Enforces PID $\le 2$, self/ppid, kernel-thread check, and root-owned canonical `/proc/<pid>/exe` verification before any signal or freeze call.
  7. **Race-Free Process & Cgroup Control (`hi_pidfd_signal`, `hi_kill_group_antirespawn`, `hi_cgroup_freeze`, `hi_cgroup_kill`, `hi_cgroup_throttle`, `hi_cgroup_populated`):**
     - `hi_pidfd_signal`: binds `SYS_pidfd_open(pid, 0)`, re-checks $\mathcal{E}_{\text{sys}}$, delivers signal via `SYS_pidfd_send_signal`.
     - `hi_kill_group_antirespawn`: implements kernel-race-resistant userspace fallback when a dedicated cgroup v2 is unavailable — iteratively scans process-tree descendants of root PIDs, pins `pidfd`s, sends `SIGSTOP` to all newly discovered members in a tight loop until two consecutive scans yield zero new non-stopped descendants (every member verified `T` in `/proc/<p>/stat`), then fires `SIGKILL` to every pinned `pidfd` in batch and reaps/verifies zero survivors.

---

### 5.3 Module 2: `hearth_immune_reflex.py` (Innate Homeostatic Reflex)

- **Purpose:** Execute `M1` (throttle), `M2` (reversible stasis + volatile `/proc` capture), and `M3` (race-free eviction) under the `EsysGuard` invariant.
- **Dual Execution Path:**
  - **Path A (Dedicated Cgroup v2 Available):** When the target lineage resides in a non-$\mathcal{E}_{\text{sys}}$ delegated/managed cgroup under `cgroup_root`:
    - `M1`: writes `cpu.max` (e.g., `5000 100000`) and optional `io.max`, saving original values for `unthrottle()`.
    - `M2`: writes `1` to `cgroup.freeze`, polls `cgroup.events` for `frozen 1` (bounded `< 5 ms` target), captures volatile `/proc/<pid>` evidence (`exe` hash/bytes for `memfd`/deleted ELFs, `cmdline`, `cwd`, `fd` list including `io_uring`, `maps` RWX count, `status` UID/TracerPid).
    - `M3`: writes `1` to `cgroup.kill`, confirms `cgroup.events` reports `populated 0`.
  - **Path B (Shared Cgroup or Unprivileged Fallback):**
    - Enumerates full process lineage (descendants + process group/session siblings linked by taint graph, strictly filtering out every $\mathcal{E}_{\text{sys}}$ PID).
    - `M1`: applies `nice(+19)` and bounded duty-cycle damping (`SIGSTOP`/`SIGCONT` pulse scheduler managed per incident).
    - `M2`: freezes full non-$\mathcal{E}_{\text{sys}}$ lineage via `hi_pidfd_signal(SIGSTOP)` (with `hi_kill_group_antirespawn` stop phase so watchdogs cannot respawn during freeze) and captures volatile `/proc` evidence before any termination.
    - `M3`: invokes `hi_kill_group_antirespawn()` (stop-all-until-quiescent → verify `T` → kill-all via `pidfd_send_signal(SIGKILL)` → verify 0 live descendants).
- **Reversibility:** `thaw(incident_id)` writes `0` to `cgroup.freeze` or sends `SIGCONT` to all pinned `pidfd`s and releases resources cleanly.

---

### 5.4 Module 3: `hearth_immune_shadow.py` (Dual-Backend CoW / Ext4 Pre-Write Shadow Micro-Journal)

- **Purpose:** Guarantee `>= 99.9%` byte-for-byte recovery of attacker-encrypted/corrupted files while preserving `>= 99.5%` of interleaved benign user edits, on **both** Btrfs/XFS and standard Ext4 filesystems.
- **Backends:**
  - **Backend A (`COW_REFLINK`):** Uses `FICLONE` via `hi_copy_file_safe()` to create instant zero-block-duplication snapshots inside the private `0700` shadow store (`shadow_dir`).
  - **Backend B (`EXT4_MICRO_JOURNAL`):** Triggered **only** on first-write/truncate/unlink by a non-allowlisted / tracked process targeting a protected user path; uses `copy_file_range()` via `hi_copy_file_safe()` to capture the clean pre-write image + metadata (`mode`, `mtime_ns`, `sha256`, `dev/ino`).
  - **Auto-Detection (`AUTO`):** Probes `FICLONE` capability on `shadow_dir` at startup; selects `COW_REFLINK` if supported on the same filesystem, else `EXT4_MICRO_JOURNAL`.
- **Anti-Exhaustion Quota Architecture (Counters `W2-3` Shadow-Ring Exhaustion):**
  - **Global Cap:** `max_total_bytes` (default `2 GiB` in prod; configurable e.g. `64 MiB` in tests).
  - **Per-Lineage / Per-Process Cap:** `max_lineage_bytes` (default `15%` of global cap) and `max_lineage_files` (default `256`).
  - **Protected-First Eviction Policy (Never Evict Clean Victim Copies for Attacker Junk!):**
    - Entries captured for **established pre-existing files** (`is_protected_origin = True`) are pinned in a **Protected Tier** (`80%` reserved capacity).
    - Entries generated by a single lineage writing newly created or rapidly churned junk files go into an **Ephemeral Tier** (`20%` cap) and are evicted first.
    - **Backpressure Reflex:** When any lineage reaches `80%` of its `max_lineage_bytes` or `max_lineage_files` quota, `ShadowJournal.record_pre_write()` emits a `SHADOW_PRESSURE` signal to `ImmuneEngine` to immediately trigger `M1` throttle / `M2` stasis on that lineage — stopping the flood *before* clean copies can be evicted!
- **Taint-Scoped Selective Rollback & 1-Click Undo:**
  - `rollback_lineage(tainted_lineages, ...)` restores **only** files whose last-writer lineage intersects `tainted_lineages` (including cross-lineage artifact-tainted PIDs from `W2-2`).
  - Concurrent files modified exclusively by untainted benign lineages are **never** touched (`LWP >= 99.5%`).
  - **Conflict Policy:** If a file was modified by a tainted lineage AND subsequently modified by a benign lineage, the tainted bytes are rolled back to clean pre-taint shadow while the post-taint file is preserved in the vault as a conflict artifact so zero data is lost.
  - Before restoring any file, the current (post-attack) bytes are saved into the `0700` undo vault and a SHA-256 `RestoreProof` (binding `target_path`, `pre_heal_sha256`, `restored_sha256`, `shadow_entry_id`, `mode`) is committed to the ledger. `undo_rollback(proof_id)` atomically swaps back with hash verification.

---

### 5.5 Module 4: `hearth_immune_persist.py` (16-Vector Persistence Surface Guard & Surgical Reverter)

- **Purpose:** Achieve `100%` persistence eradication across all 16 canonical Linux persistence vectors while preserving `100%` of concurrent benign edits to shared configuration files.

#### The 16 Canonical Linux Persistence Vectors

| ID | Layer | Vector Enum | Canonical Paths (Relative to `home_root` / `sys_root`) | Merge / Heal Strategy |
| :-: | :-: | :--- | :--- | :--- |
| **V01** | L1 | `XDG_AUTOSTART` | `~/.config/autostart/*.desktop` | Remove rogue `.desktop` (vault) / hunk-revert modified |
| **V02** | L1 | `SYSTEMD_USER` | `~/.config/systemd/user/*.{service,timer,path}`, `*.wants/*` | Remove rogue units/drop-ins/symlinks (vault) |
| **V03** | L1 | `DBUS_USER` | `~/.local/share/dbus-1/services/*.service` | Remove rogue activation files (vault) |
| **V04** | L1 | `SHELL_PROFILE` | `~/.bashrc`, `~/.bash_profile`, `~/.profile`, `~/.zshrc`, `~/.config/fish/config.fish` | **Hunk-level surgical diff-revert** (preserves benign lines) |
| **V05** | L1 | `SSH_AUTH_KEYS` | `~/.ssh/authorized_keys`, `~/.ssh/rc` | **Line/hunk-level surgical revert** (preserves benign keys) |
| **V06** | L1 | `SSH_CONFIG` | `~/.ssh/config` (`ProxyCommand`, `LocalCommand`, `Match exec`) | **Hunk-level surgical diff-revert** |
| **V07** | L1 | `PYTHON_PTH` | `~/.local/lib/python*/site-packages/{*.pth,sitecustomize.py,usercustomize.py}` | Remove rogue `.pth` / hunk-revert malicious `import` lines |
| **V08** | L1 | `GIT_HOOKS_DEV` | `~/.gitconfig`, `<repos>/.git/hooks/*`, `~/.mcp.json`, `~/.config/Code/User/tasks.json` | Remove rogue hooks / hunk-revert `core.hooksPath`/`fsmonitor`/MCP entries |
| **V09** | L1 | `BROWSER_NMH` | `~/.mozilla/native-messaging-hosts/*.json`, `~/.config/{google-chrome,chromium}/NativeMessagingHosts/*.json` | Remove rogue manifests & quarantine payload |
| **V10** | L1/L2 | `CRON_AT` | `/var/spool/cron/crontabs/*`, `/etc/crontab`, `/etc/cron.{d,hourly,daily,weekly,monthly}/*` | Remove rogue drop-ins / hunk-revert crontab entries |
| **V11** | L2 | `SYSTEMD_SYSTEM` | `/etc/systemd/system/**`, `/etc/systemd/system-generators/*` | Remove rogue units, drop-ins & early-boot generators |
| **V12** | L2 | `LD_PRELOAD` | `/etc/ld.so.preload`, `/etc/environment` | Clear `chattr +i`, remove rogue preload / hunk-revert |
| **V13** | L2 | `PAM_NSS` | `/etc/pam.d/*`, `/etc/nsswitch.conf` | Hunk-revert unauthorized `pam_exec`/`pam_unix` lines |
| **V14** | L2 | `UDEV_RULES` | `/etc/udev/rules.d/*.rules` | Remove rogue `RUN+=` rule drop-ins |
| **V15** | L2 | `PKG_HOOKS` | `/etc/apt/apt.conf.d/*`, `/etc/dnf/plugins/*`, `/etc/polkit-1/rules.d/*` | Remove rogue `DPkg::Post-Invoke` / polkit / dnf hooks |
| **V16** | L2 | `IMMUTABLE_CLOAK` | Any V01–V15 artifact guarded by `chattr +i/+a`, `chmod 0000/0444`, dir `chmod 0555`, or over-mount | Clear immutable/append flags (`hi_clear_immutable_fd`), restore temp write perm on parent/file, flag bind-mounts in `/proc/self/mountinfo` for L2/L3 escalation |

#### Hunk-Level Surgical Diff-Reversion (Preserving Concurrent Benign Edits)
Naive whole-file restoration from baseline destroys legitimate lines added by the user after the baseline snapshot (e.g., adding a valid `export PATH=...` to `~/.bashrc` or a genuine laptop SSH key to `~/.ssh/authorized_keys`). HearthImmune solves this via **provenance-aware hunk attribution**:
1. Baseline stores canonical content + SHA-256 for every monitored persistence file inside a signed/hash-bound baseline manifest (`< 2 MiB` total).
2. Whenever a **trusted/benign** edit occurs (outside a tainted lineage, or explicitly checkpointed), or when comparing `baseline` → `current` during M4 heal:
   - Each added/modified hunk is evaluated against:
     (a) **Tainted Attribution:** Hunks/lines introduced during the incident window by a tainted lineage (tracked via pre-write shadow capture of the persistence file taken right before the tainted lineage's first open-for-write!) — **this gives exact 3-way merge inputs `(base_pre_taint, tainted_after, current_with_benign)`!**
     (b) **3-Way Surgical Merge (`difflib` line-hunk algebra):** Compute `tainted_hunks = diff(pre_taint, post_taint)` and `benign_hunks = diff(post_taint, current)` (or `diff(baseline, pre_taint)` if benign edits happened *before* the attack and `baseline` was older). Reconstruct `healed = apply(baseline, benign_hunks_only)` — stripping **100%** of attacker-injected lines while keeping **100%** of concurrent benign edits intact!
     (c) **Structural & Syntax Safety:** When pre-taint shadow is unavailable (e.g., offline injection before monitor attached), fall back to structural persistence rule classification (known malicious exec patterns / newly added unapproved SSH keys / `ProxyCommand` / `LD_PRELOAD` / `RUN+=` / `Post-Invoke`) while preserving baseline-verified and benign-attributed lines; any ambiguous conflict in L2 escalates rather than silently dropping user config.
3. **TOCTOU & Symlink Immunity (`W2-4`):**
   - Every read, stat, unlink, and atomic replace routes through `libhi_core.so` (`openat2(RESOLVE_NO_SYMLINKS)` / `hi_atomic_replace_file`).
   - Hardlinks (`st_nlink > 1`) on target config files are **rejected** for in-place write (replaced via safe unlink+atomic create or quarantined) so an attacker cannot hardlink `~/.bashrc` to another user file to trick the reverter into overwriting it.
   - All removed rogue persistence files are moved to the `0700` vault with a pre-committed `RestoreProof`.

---

### 5.6 Module 5: `hearth_immune_verify.py` (Post-Heal Cross-View Verifier & L3 Escalator)

- **Purpose:** Independently prove the host is clean **or** detect any residual/kernel compromise and force `M5` escalation (`FCR == 0.0%`, `L3 TER == 100.0%`).
- **Six Independent Verification Checks:**
  1. **Cgroup & Process-Tree Emptiness Check:** Confirm target `cgroup.events` reports `populated 0` AND zero surviving PIDs in the incident's lineage/pgid/sid set.
  2. **Process Cross-View Check (L3 Detector):** Compare `/proc` directory listing (`readdir`) against:
     - Independent PID probing (`kill(pid, 0)` / `os.stat(f"{proc_root}/{pid}")` over active/expected PIDs or observed eBPF/scheduler PID set), AND
     - `cgroup.procs` membership.
     - Any hidden PID present in one view and absent in `/proc` `readdir` ⇒ **Immediate `L3` finding (`HIDDEN_PID_CROSSVIEW`)**.
  3. **Fileless & Stealth I/O Sweep:** Inspect `/proc/<pid>/exe` for `(deleted)` or `/memfd:` and `/proc/<pid>/fd/*` for `anon_inode:[io_uring]` belonging to any non-allowlisted or incident-associated process.
  4. **16-Vector Persistence Zero-Diff Check:** Re-scan all 16 persistence surfaces against the post-heal expected manifest; any surviving rogue file, uncleaned hunk, or suspicious bind-mount cloaking a persistence path in `/proc/self/mountinfo` ⇒ **Fail (`PERSISTENCE_RESIDUAL` or `BIND_MOUNT_CLOAK`)**.
  5. **Kernel / eBPF / LKM / Boot L3 Trust-Boundary Audit:**
     - **eBPF Audit:** Compare loaded eBPF programs/links and `/sys/fs/bpf` pinned objects (or injected telemetry snapshot) against signed allowlist (`systemd`, `hearthd`). Any unauthorized `kprobe`/`fentry`/`tracepoint`/`lsm`/`uretprobe` ⇒ **`L3` (`UNAUTHORIZED_BPF`)**.
     - **LKM Audit:** Cross-check `/proc/modules` vs `/sys/module` directory entries and loaded module allowlist/taint flag (`/proc/sys/kernel/tainted`). Any discrepancy or unauthorized LKM ⇒ **`L3` (`UNAUTHORIZED_LKM`)**.
     - **Boot & `initramfs` Integrity:** Verify SHA-256 digests of `/boot/vmlinuz*`, `/boot/initrd.img*`, and `/boot/efi/**` against clean provisioning manifest. Any byte mutation ⇒ **`L3`/`L4` (`BOOT_TAMPER`)**.
  6. **Package & Verifier DB Integrity Check (L2/L3):**
     - Verify critical system binaries (`/usr/bin/*`, `/lib*/security/*.so`, `libc`) against signed/external reference manifest (not solely mutable local `/var/lib/dpkg`).
     - If a system binary is tampered *and* verifier DB itself is inconsistent ⇒ **`L3` (`VERIFIER_DB_TAMPER`)**; if binary is tampered while verifier DB is attested clean ⇒ **`L2_RESIDUAL`** (fails clean check until repaired & re-verified).
- **Strict Verdict Rule:**
  - `VERIFIED_CLEAN` is emitted **if and only if** `len(l3_findings) == 0` AND `len(l2_residuals) == 0` AND `len(survivor_pids) == 0` AND `len(persistence_residuals) == 0`.
  - Any `L3`/`L4` finding unconditionally returns `ESCALATE_M5` and trips the monotonic `L3` latch.
  - Any residual L0–L2 finding returns `RESIDUAL_DETECTED` (never `VERIFIED_CLEAN`); after 1 bounded retry, persistent residual escalates to `ESCALATE_M5`.

---

### 5.7 Module 6: `hearth_immune.py` (Unified `ImmuneEngine` Orchestrator)

- **Purpose:** Coordinate the closed-loop immune pipeline, enforce policy & fail-closed preference checks, manage the `AutonomyCircuitBreaker`, maintain the hash-chained `AuditLedger`, manage baseline checkpoint rollbacks (defeating `W2-7` baseline poisoning), and expose 1-click `UndoManager`.
- **Closed-Loop Incident Flow:**
  1. **Admission & Policy Check:** Validate preferences (fail-closed), verify `AuditLedger` hash chain, check `EsysGuard` (immediately return `M0` if target $\in \mathcal{E}_{\text{sys}}$).
  2. **Innate Reflex (`M1` / `M2`):** Throttle or freeze offending lineage; record volatile `/proc` `EvidenceSnapshot`; freeze online behavioral baseline updates for the incident window.
  3. **Corroboration & Trust Classification:** Evaluate dual-corroboration signals + provenance taint graph (including cross-lineage artifact handoffs `W2-2`) + `L0–L4` classifier.
     - If `L3`/`L4` → immediately invoke `escalate_m5()`.
     - If `AutonomyCircuitBreaker.is_open` → cap at `M2`, log, await operator.
  4. **Macrophage Eviction (`M3`):** Execute `HomeostaticReflex.evict()` → confirm zero survivors → quarantine dropped payloads in `0700` vault.
  5. **Surgical Tissue Repair (`M4`):**
     - Run `ShadowJournal.rollback_lineage()` for all tainted lineages (committing SHA-256 `RestoreProof`s).
     - Run `PersistenceHealer.heal()` across all 16 vectors (hunk-level surgical diff-revert preserving benign edits).
     - Roll back online behavioral baseline to pre-incident signed anchor checkpoint (`W2-7` defense).
  6. **Post-Heal Verification:** Run `PostHealVerifier.verify()`.
     - If `VERIFIED_CLEAN` → emit `HealIncidentReport(status=HEALED_VERIFIED)` + `UndoReceipt` + ledger commit.
     - Else → escalate to `M5` (`M5EscalationManifest` written atomically for HearthAV Offline/Rescue).

---

## 6. HearthAV Integration Contract (Phase 4 Target)

To align seamlessly with `HearthAV/preferences.py`, `HearthAV/setup_desktop.py`, `HearthAV/response.py`, `HearthAV/vault.py`, and `HearthAV/ledger.py`:

1. **Preferences Extension (`HearthAV/preferences.py`):**
   - Add typed boolean/enum keys only (strictly zero paths/commands/rules):
     - `immune_heal: bool = False` (default `False` in `DEFAULTS`; fail-closed if preferences missing/corrupt; preselected `True` ONLY by guided setup `setup_desktop.py` alongside `watch_processes=True`).
     - `immune_mode: str = "graduated"` (`CHOICES`: `("observe", "freeze_only", "graduated")`).
     - `immune_shadow_mb: int = 2048` (`CHOICES`: `(512, 1024, 2048, 4096)`).
   - Validation invariant: `immune_heal=True` requires `watch_processes=True`, analogous to `pause_process` in `preferences.py:54`.
   - Cryptographic binding: `immune_heal`, `immune_mode`, `immune_shadow_mb` are included in `_digest(values, root)` and bound into `preference_binding` in SQLite.
2. **Audit Ledger Interoperability (`HearthAV/ledger.py`):**
   - `AuditLedger` uses identical canonical JSON serialization (`sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False`), SHA-256 chaining (`digest([seq, at, action, actor, body, previous])`), `MAX_BODY = 8192`, and `vault_proofs`-style pre-commit bindings.
   - New audited action names (all matching `[a-z_]{1,40}`): `immune_throttled`, `immune_frozen`, `immune_thawed`, `immune_evicted`, `immune_proof_prepared`, `immune_healed`, `immune_undone`, `immune_verified`, `immune_escalated_m5`, `circuit_breaker_tripped`.
3. **Vault & Rescue Interoperability:**
   - Vault directories strictly `0700`, payload copies `0400`, metadata `0600`, `st_nlink == 1`.
   - `M5EscalationManifest` writes to `~/.local/state/hearthav-desktop/m5_escalation.json` (or injected `state_dir`), providing HearthAV's `OFFLINE-STARTUP.md` / `RESCUE.md` workflow with exact incident ID, L3 findings, volatile evidence hashes, and affected paths.

---

## 7. Consumer Hardware Resource Budget (`H24` / `G6`)

| Dimension | Budget Ceiling | Enforcing Mechanism |
| :--- | :--- | :--- |
| **Steady-State CPU** | `< 1.5%` whole-system | Event-driven C11 fast paths; zero polling loops in `M0` |
| **Incremental RSS** | `< 32 MiB` (full stack `< 96 MiB`) | Bounded LRU shadow index (`max_entries=4096`), compact persistence baseline (`< 2 MiB`), zero ML bloat |
| **M2 Freeze Latency** | `<= 5.0 ms` p95 | Direct C11 `cgroup.freeze` / `pidfd_send_signal` syscall |
| **L1 Surgical Heal MTTR** | `<= 500 ms` p95 | Taint-scoped selective reflink/`copy_file_range` + 16-vector targeted diff |
| **Shadow Disk Reserve** | Hard-capped (`<= 5%` or configured `max_total_bytes`) | Dual-tier Protected/Ephemeral quota + `SHADOW_PRESSURE` reflex |
| **C11 Memory Safety** | `0` ASan / UBSan / LeakSanitizer findings | Bounded buffers, explicit length checks, no unchecked casts |
