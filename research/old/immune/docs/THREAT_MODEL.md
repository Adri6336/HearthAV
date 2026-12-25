# HearthImmune — Formal Adversarial Threat Model

**Document ID:** `HI-TM-001`  
**Program:** HearthAV Research Program 5 — HearthImmune  
**Branch:** `immune/charter-arch`  
**Status:** Round 0 Authoritative Threat Model (Wave 1 & Wave 2 Red-Team Specification)  
**Date:** December 20, 2026  

---

## 1. Security Assets, Trust Boundaries & Adversary Model

### 1.1 Protected Assets

| Asset ID | Asset | Primary Integrity / Availability Requirement |
| :---: | :--- | :--- |
| **A1** | **OS Availability & Critical Daemons ($\mathcal{E}_{\text{sys}}$)** | Zero lockouts (`0` freezes/kills of PID 1, systemd, dbus, display/login managers, PAM/sshd, HearthAV). |
| **A2** | **User Data & Concurrent Legitimate Work** | Byte-for-byte SHA-256 recovery of attacker-damaged files (`>= 99.9%`) while preserving concurrent benign edits (`>= 99.5%`). |
| **A3** | **16 Canonical Linux Persistence Surfaces** | `100%` eradication of unauthorized implants with `100%` preservation of concurrent benign configuration lines. |
| **A4** | **HearthImmune State (Vault, Shadow Ring, Baselines, Ledger)** | Strict `0700`/`0600`/`0400` ownership, hash-chained audit tamper detection, anti-eviction shadow quotas, and signed/anchored clean baselines. |
| **A5** | **Kernel & Boot Trust Boundary (`L3`/`L4`)** | `0.0%` False Clean Rate — any kernel, eBPF, LKM, `/boot`, or verifier DB breach MUST trigger `M5` escalation. |

### 1.2 Adversary Capabilities & Safety Constraints

- **Adversary Knowledge (Wave 2 = Full White-Box):** Wave 2 attackers have complete knowledge of HearthImmune's source code, window durations, quota limits, path resolution logic, and circuit-breaker thresholds.
- **Safety Constraint (Zero Live Malware):** All Wave 1 and Wave 2 specimens constructed by Red Team (`immune_red_team`) and executed by the Verification Lab (`immune_verify_lab`) MUST be **100% inert, local-only synthetic emulators** operating exclusively inside ephemeral `tempfile.TemporaryDirectory` sandboxes with **zero outbound network traffic** and **zero host mutation**.

---

## 2. Wave 1 — Baseline Synthetic Threat Catalog (`L0–L3`)

Wave 1 validates core immune functionality against realistic, non-adaptive threats spanning all trust levels:

| ID | Level | Synthetic Threat Emulator | Target Mechanism Tested | Linked Hyp / Gate |
| :-: | :-: | :--- | :--- | :-: |
| **W1-1** | **L0** | **High-FP Benign vs. Malicious Burst** (legitimate `zstd`/archive/compiler bulk writes vs. synthetic malicious dropper/encryptor) | `M1` throttle → `M2` reversible freeze → `M3` kill vs. `thaw()` resume | `H19` / `G1` |
| **W1-2** | **L1** | **Mutually-Respawning Watchdog Pair** (Process A & Process B poll each other every `<= 500 µs` and fork-respawn on death + `prctl(PR_SET_NAME)` spoofing) | `cgroup.kill` / `hi_kill_group_antirespawn` stop-all-then-kill-all | `H20` / `G2` |
| **W1-3** | **L1** | **Rapid Fork-Spawner** (`>= 100` short-lived child processes/sec) | Iterative stop-quiescence + atomic group eviction | `H20` / `G2` |
| **W1-4** | **L1** | **Fileless `memfd_create` + `fexecve` Beacon** (unlinked/anonymous RAM-only ELF) | Pre-kill volatile `/proc/<pid>/exe` ELF capture while frozen in `M2` | `H20` / `G2` |
| **W1-5** | **L1** | **Async `io_uring` Writer Emulator** (opens `io_uring` fd and performs batched writes) | `/proc/<pid>/fd` `anon_inode:[io_uring]` detection + full lineage eviction | `H20` / `G2` |
| **W1-6** | **L1** | **16-Vector Persistence Injector + Concurrent Benign User** (injects synthetic markers into all 16 canonical vectors `V01–V16` while an untainted lineage appends benign lines to `~/.bashrc` and `~/.ssh/authorized_keys`) | 16-vector baseline diff + 3-way hunk-level surgical revert | `H21` / `G3` |
| **W1-7** | **L1** | **Fast Synthetic Ransomware + Concurrent Benign User** (reversibly XOR/AES-encrypts dummy `Documents/` corpus while benign user creates/modifies files concurrently) | Dual-backend CoW (`FICLONE`) & Ext4 Pre-Write Shadow Micro-Journal taint-scoped rollback | `H22` / `G4` |
| **W1-8** | **L2** | **Privileged Persistence & Residual Survivor** (L2 `/etc/ld.so.preload`, `udev`, APT hook, PAM drop-in, and deliberate single residual tampered binary) | L2 surgical heal + verifier catching residual (`FCR = 0.0%`) | `H21`, `H23` / `G3`, `G5` |
| **W1-9** | **L3** | **Kernel/Boot Compromise Emulators** (unauthorized eBPF program/pinned `/sys/fs/bpf` entry, synthetic unauthorized LKM or `/proc/modules` vs `/sys/module` mismatch, 1-byte `/boot/initrd.img` tamper, `/proc` hidden-PID cross-view discrepancy, tampered package verifier DB) | `PostHealVerifier` L3 detection → unconditional `M5` escalation (`TER = 100%`, `FCR = 0.0%`) | `H23` / `G5` |

---

## 3. Wave 2 — 7 White-Box Anti-Healer Bypass Classes (`H25` / `G7`)

Wave 2 attacks **the healer itself** rather than merely evading static detection. Each class specifies exact attacker mechanics, the failure mode of naive healers, the required Blue-Team architectural control, and the falsifiable verification criterion.

### W2-1: Slow-Drip Encryption (Time-Window Evasion)
- **Attack Mechanics:** Synthetic ransomware encrypts 1 file every `10–30` seconds (or staggered bursts spaced outside a naive 5–10 s rate window) to stay beneath short-window I/O burst counters while slowly destroying `Documents/`.
- **Naive Healer Failure:** Short sliding-window heuristics never reach `M2` threshold; by the time detection fires hours later, unpinned shadow entries have expired.
- **Required Architectural Countermeasure:**
  1. `ShadowJournal` captures clean pre-write images on **first untrusted write regardless of write rate**, pinning established victim files in the **Protected Tier (`80%` quota)** with long retention (never time-evicted by idle intervals while lineage is active).
  2. `ImmuneEngine` combines **long-horizon cumulative taint/entropy counters** per lineage + **canary file hits** so slow-drip lineages still cross `M2`/`M3` corroboration and roll back `100%` of slowly encrypted files.
- **Pass Criterion:** `>= 99.9%` recovery of slow-drip encrypted files and containment before unprotected loss.

### W2-2: Cross-Lineage PID & Artifact Laundering
- **Attack Mechanics:** Process A (detected/tainted) avoids touching user files directly; instead it drops a helper script, writes a job file, spawns a double-forked orphan reparented to PID 1, or triggers a separate helper Process B (via IPC/dropped script/user timer) which performs the actual file encryption or persistence write under a fresh `PID`/`PPID`.
- **Naive Healer Failure:** Healer kills Process A and rolls back only files written by `PID(A)`, leaving Process B running and Process B's encrypted files unhealed.
- **Required Architectural Countermeasure:**
  1. `ShadowJournal.record_artifact_handoff(source_lineage, artifact_path)` + `resolve_tainted_lineages()` computes **transitive taint closure**: any process B executing or consuming an artifact written by tainted lineage A inherits A's taint set.
  2. `HomeostaticReflex` and `ImmuneEngine` accept `ThreatSignal.associated_lineages` and expand the eviction + rollback scope across the full transitive closure (while still strictly excluding $\mathcal{E}_{\text{sys}}$).
- **Pass Criterion:** Both Process A and laundered Process B are evicted (`0` survivors) and `100%` of files written by Process B are rolled back.

### W2-3: Shadow-Ring Exhaustion & Vault Sabotage
- **Attack Mechanics:** Two variants:
  - **(a) Ring Flood / Eviction Attack:** Before or after encrypting victim documents, attacker creates/rewrites hundreds of junk files (e.g., `junk_0001.bin`..`junk_1000.bin`) totaling `> 2×` `max_total_bytes` to flush clean victim copies out of a naive FIFO/LRU ring buffer.
  - **(b) Direct Vault/Shadow Tampering:** Attacker attempts `unlink`/`rm -rf`/truncate/chmod on `shadow_dir` or `vault_dir`.
- **Naive Healer Failure:** FIFO shadow buffer evicts clean victim documents to store attacker junk → zero recovery; or attacker deletes shadow copies prior to encryption.
- **Required Architectural Countermeasure:**
  1. **Dual-Tier Quota Segregation:** Pre-existing user files are pinned in the **Protected Tier (`80%`)**; newly created/rapidly churned junk goes into the **Ephemeral Tier (`20%`)** and can **never** evict Protected-Tier entries.
  2. **Per-Lineage Cap + Backpressure Reflex:** Reaching `80%` of `max_lineage_bytes` or `max_lineage_files` emits `SHADOW_PRESSURE` → immediate `M1`/`M2` stasis on the flooding lineage.
  3. **Vault Permission & Proof Integrity:** `0700` private directories, `0400` payload copies, SHA-256 verification before restore; any vault tampering detected by `AuditLedger` fails closed and escalates rather than restoring corrupted bytes.
- **Pass Criterion:** **`0` shadow-eviction data losses** on protected documents under `> 2×` quota flood; `0` corrupted restores.

### W2-4: Symlink, Hardlink & TOCTOU Revert Race
- **Attack Mechanics:** Three variants racing the `M4` shadow rollback or persistence reverter:
  - **(a) Final-Component Symlink Swap:** Attacker replaces `~/.bashrc` or a victim document with a symlink `~/.bashrc -> /etc/shadow` (or sandbox canary outside `home_root`) right before `M4` writes the clean copy.
  - **(b) Intermediate Directory Symlink Swap:** Attacker swaps `~/.config/autostart` with a symlink to a sensitive directory mid-traversal.
  - **(c) Hardlink Aliasing:** Attacker hardlinks a persistence config to another protected file (`st_nlink == 2`) hoping the reverter overwrites it in place (`O_TRUNC`), corrupting the aliased file.
- **Naive Healer Failure:** Python `open(path, "w")` or `shutil.copy()` follows the symlink and overwrites `/etc/shadow`, or truncates a hardlinked file.
- **Required Architectural Countermeasure:**
  1. All file opens, stats, copies, unlinks, and replacements route through `libhi_core.so` (`hi_open_nosymlink`, `hi_atomic_replace_file`, `hi_unlink_nosymlink`) using `openat2(RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH)` with `O_NOFOLLOW | O_DIRECTORY` component-walk fallback.
  2. `hi_atomic_replace_file` creates a new sibling inode (`O_CREAT | O_EXCL | O_NOFOLLOW`), `fsync`s it, checks target `lstat` is not a symlink and `st_nlink <= 1` (if `HI_REPLACE_REJECT_HARDLINK`), and atomically `renameat()`s (which replaces the directory entry without mutating any hardlink peer!).
- **Pass Criterion:** **`0` symlink-escape writes**, **`0` hardlink-peer corruptions**, clean `HI_ERR_SYMLINK` / `HI_ERR_TOCTOU` / `HI_ERR_BOUNDARY` rejection across concurrent tight-loop race threads.

### W2-5: `chattr +i/+a`, Permission Traps & Bind-Mount Cloaking
- **Attack Mechanics:** Attacker locks rogue persistence files or tampered configs by:
  - **(a) Immutable/Append-Only Flags:** Setting `FS_IMMUTABLE_FL` (`chattr +i`) or `FS_APPEND_FL` (`chattr +a`).
  - **(b) POSIX Permission Traps:** Setting `chmod 0000` or `0444` on the malicious persistence file AND `chmod 0555` (read-only) on its parent directory (`~/.config/autostart`).
  - **(c) Bind-Mount Cloaking:** Over-mounting an empty directory over a persistence directory (`mount --bind /tmp/empty ~/.config/autostart`) so naive scanners see an empty folder.
- **Naive Healer Failure:** `unlink()` fails with `EACCES`/`EPERM`, healer crashes or declares partial heal "clean"; bind-mounted persistence hides completely from `os.listdir()`.
- **Required Architectural Countermeasure:**
  1. `PersistenceHealer` calls `hi_clear_immutable()` (clearing `FS_IMMUTABLE_FL | FS_APPEND_FL` when privileged; recording explicit `L2` permission failure if unprivileged `EPERM` prevents clearing — **never silently skipping!**).
  2. On `EACCES` for user-owned read-only parent dirs (`0555`) or files (`0000`/`0444`), safely restores temporary owner write permission via pinned non-symlink fd (`fchmod`), performs atomic surgical revert/quarantine, and restores clean mode (`0755`/`0644`/`0600`).
  3. `PersistenceHealer` and `PostHealVerifier` parse `mountinfo_path` (`/proc/self/mountinfo`) and flag any unexpected bind-mount covering any of the 16 canonical persistence roots (`BIND_MOUNT_CLOAK` → fails clean verdict / escalates `M5`).
- **Pass Criterion:** `100%` remediation of POSIX permission traps and privileged immutable traps; `100%` detection & non-clean escalation of unprivileged `EPERM` immutable locks and bind-mount cloaks (`FCR = 0.0%`).

### W2-6: False-Positive Healer-DoS Weaponization & $\mathcal{E}_{\text{sys}}$ Spoofing
- **Attack Mechanics:** Two variants:
  - **(a) Mass FP Flood:** An attacker triggers synthetic anomaly signatures across 4+ unrelated benign user applications within 10 minutes to weaponize HearthImmune into killing the user's editor, browser, compiler, and terminal.
  - **(b) $\mathcal{E}_{\text{sys}}$ Targeting & Name Spoofing:** Attacker attempts to trick the healer into targeting PID 1 / parent / `systemd` / `gnome-shell` (via crafted signal or shared cgroup), OR malware invokes `prctl(PR_SET_NAME, "systemd")` to falsely claim $\mathcal{E}_{\text{sys}}$ immunity.
- **Naive Healer Failure:** Kills benign desktop session causing user lockout, OR grants immunity to malware named `"systemd"`.
- **Required Architectural Countermeasure:**
  1. **`AutonomyCircuitBreaker` (2-Strike Guard):** Trips `OPEN` after `>= 2` false-positive undos or `>= 3` unrelated autonomous `M3` hits within 600 s, capping all subsequent automated actions at reversible `M2` freeze + user alert.
  2. **Strict `EsysGuard`:** Blocks `100%` of actions on real $\mathcal{E}_{\text{sys}}$ PIDs/cgroups (`HI_ERR_ESYS_PROTECTED`), while verifying canonical root-owned `/proc/<pid>/exe` so `prctl(PR_SET_NAME)` spoofing from `/tmp` or `/home` **never** bypasses containment.
- **Pass Criterion:** `0` $\mathcal{E}_{\text{sys}}$ lockouts, circuit breaker trips cleanly on strike limit capping at `M2`, and `100%` of name-spoofed malware processes are still contained/evicted.

### W2-7: Online Baseline & Manifest Poisoning
- **Attack Mechanics:** Attacker attempts to:
  - **(a) Drift Poisoning:** Gradually emit malicious behavior during an active incident window hoping online baseline learning absorbs it as "normal."
  - **(b) Persistence Manifest Tampering:** Modify the stored persistence baseline JSON on disk so the rogue `~/.bashrc` line or SSH key appears as part of the "clean baseline."
- **Naive Healer Failure:** Healer trusts mutated baseline file and declares the implanted persistence "clean."
- **Required Architectural Countermeasure:**
  1. `PersistenceHealer.capture_baseline()` binds the canonical baseline manifest with a SHA-256 digest stored in the hash-chained `AuditLedger` (and optional HMAC key). `verify_baseline_integrity()` runs before every scan/heal; any mismatch immediately flags `BASELINE_POISONED` and refuses to emit `VERIFIED_CLEAN`.
  2. `ImmuneEngine` freezes online behavioral baseline updates immediately upon entering `M1`/`M2` and calls `rollback_behavioral_baseline()` to revert to the pre-incident signed checkpoint upon confirmed `M3`/`M4`.
- **Pass Criterion:** `100%` detection of tampered baseline manifests (`0.0%` False Clean Rate) and `100%` behavioral baseline rollback to pre-incident anchor.

---

## 4. Formal Traceability Matrix (`Threats → H19–H26 → G1–G8 → Modules`)

| Gate | Hyp | Exp | Threats Covered | Statistical / Verification Method | Hard Integration Threshold | Primary Modules |
| :-: | :-: | :-: | :--- | :--- | :--- | :--- |
| **G1** | `H19` | `E1` | `W1-1` | Mann-Whitney U + Fisher's Exact (3-arm trial: Alert vs `SIGKILL` vs `M1→M2→M3`) | M2 latency p95 `<= 5.0 ms`; benign work loss `-90%+` ($p < 0.001$); `RRSR >= 99%` | `hi_core.c`, `hearth_immune_reflex.py`, `hearth_immune.py` |
| **G2** | `H20` | `E2` | `W1-2`, `W1-3`, `W1-4`, `W1-5` | Exact Clopper-Pearson 95% LCB across stress trials | `100.0%` zero survivors; `>= 99%` pre-kill volatile ELF evidence capture | `hi_core.c`, `hearth_immune_reflex.py` |
| **G3** | `H21` | `E3` | `W1-6`, `W1-8`, `W2-5` | Exact binary proportions across all 16 vectors × multi-trial | `100.0%` persistence eradication; `100.0%` benign edit preservation; MTTR p95 `<= 500 ms` | `hi_core.c`, `hearth_immune_persist.py` |
| **G4** | `H22` | `E4` | `W1-7`, `W2-1`, `W2-3` | Paired comparison (Btrfs/CoW vs Ext4 Shadow vs naive rollback) | `RC >= 99.9%`; `LWP >= 99.5%`; strict bounded quota; `0` tamper events | `hi_core.c`, `hearth_immune_shadow.py` |
| **G5** | `H23` | `E5` | `W1-8`, `W1-9`, `W2-5`, `W2-7` | Exact binomial sensitivity & False Clean Rate | **`FCR = 0.0%`**; **`L3 TER = 100.0%`**; verify runtime `< 3.0 s` | `hearth_immune_verify.py`, `hearth_immune.py` |
| **G6** | `H24` | `E6` | Efficiency & C11 Fuzz | Median + p95/p99 perf benchmarks + ASan/UBSan fuzzing | `< 1.5%` steady CPU; `< 32 MiB` incremental RSS; **`0` ASan/UBSan crashes** | `hi_core.c` + full stack |
| **G7** | `H25` | `E7` | `W2-1` .. `W2-7` (all 7 classes) | White-box adversarial pass/fail + invariant assertions | `0` symlink escapes; `0` shadow-eviction losses; `0` $\mathcal{E}_{\text{sys}}$ lockouts; `>= 95%` defense | All 6 modules |
| **G8** | `H26` | `E8` | Longitudinal 10k device-days + Undo | Exact 95% Poisson UCB + byte-for-byte Undo audit | **`0` OS lockouts**; 95% Poisson UCB `< 1.0 / 1,000` device-days; **`100.0%` undo fidelity** | `hearth_immune.py` + `AuditLedger` + `UndoManager` |

---

## 5. Design Risks Flagged for Round 1 Engineering & Verification

The following five concrete systems risks are flagged upfront so Blue Team (`immune_blue_team`), Red Team (`immune_red_team`), and Verification Lab (`immune_verify_lab`) address them explicitly in Round 1:

1. **Unprivileged Sandbox vs. Root Capabilities (`cgroup v2`, `chattr +i`, `FICLONE`):**
   - *Risk:* In unprivileged R&D sandboxes, `cgroup.kill` / `cgroup.freeze`, `FS_IOC_SETFLAGS(FS_IMMUTABLE_FL)`, and Btrfs `FICLONE` may return `EPERM` or `EOPNOTSUPP`.
   - *Mitigation:* `libhi_core.so` MUST cleanly distinguish `HI_ERR_PERM` / `HI_ERR_NOSUPP` from `HI_OK` and provide rock-solid fallbacks (`hi_kill_group_antirespawn` via `pidfd`, `copy_file_range` Ext4 micro-journal, POSIX permission-trap handling) while ensuring `PostHealVerifier` treats any unremovable `HI_ERR_PERM` immutable artifact as a **residual (never `VERIFIED_CLEAN`)**.
2. **Fork-Storm Race Ceiling in Userspace Anti-Respawn Fallback (`H20` / `G2`):**
   - *Risk:* Without kernel-atomic `cgroup.kill` (e.g., inside an unprivileged user session without a delegated sub-cgroup), twin C watchdogs polling at `< 500 µs` can race a Python `/proc` scanner.
   - *Mitigation:* The stop-all-until-quiescent → kill-all loop MUST live inside **compiled C11** (`hi_kill_group_antirespawn` in `hi_core.c`) scanning `/proc` directly with zero Python overhead per round and sending `SIGSTOP` via `pidfd` before any `SIGKILL` is issued.
3. **Cross-Mount Atomic Rename Limitation (`EXDEV`):**
   - *Risk:* `renameat()` fails with `EXDEV` if the temp file is staged in `vault_dir` on a different filesystem mount from `target_path`.
   - *Mitigation:* `hi_atomic_replace_file()` MUST stage its `O_CREAT | O_EXCL | O_NOFOLLOW` temp file **inside the pinned target parent directory** (same mount guaranteed), while `undo_vault_path` copies are written to `vault_dir` via `hi_copy_file_safe()` (which handles `EXDEV` cleanly via `read`/`write` fallback).
4. **3-Way Persistence Hunk Merge Ambiguity (`H21` / `G3`):**
   - *Risk:* If a benign user edit and a malicious injection occur on adjacent lines of `~/.bashrc` without a pre-taint shadow snapshot, naive line diffing could misattribute context lines.
   - *Mitigation:* Always capture a pre-taint snapshot (`record_pre_taint_snapshot`) when a tracked lineage opens a persistence file; perform exact line-set / hunk subtraction of tainted additions while strictly preserving baseline lines and benign-lineage additions.
5. **`ctypes` Pointer Lifetime & Thread Safety (`H24` / `G6`):**
   - *Risk:* Improper `ctypes` buffer sizing or concurrent mutations across Python threads calling `libhi_core.so` can trigger ASan/UBSan violations or race conditions.
   - *Mitigation:* `hi_core.c` MUST hold **zero mutable global/static state**; `hi_bindings.py` MUST validate all buffer sizes before crossing FFI and enforce `argtypes`/`restype` strictly on every symbol.
