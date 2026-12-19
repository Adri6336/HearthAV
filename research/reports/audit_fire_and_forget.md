# Fire-and-Forget Autonomous Linux Defense Architecture: Deep Audit & Next-Gen Evolution Blueprint

**Division**: Fire-and-Forget Autonomous Linux Defense Architecture — HearthAV Next-Gen R&D Organization  
**Audit Date**: 2026-12-18  
**Baseline Audited**: HearthAV Desktop `4.1.0~rc2~dev5.2` & Core `0.2.0~dev5.2` (Base commit `44981bf80367727a2b2c68e42d188d851ee8755f`)  
**Mission**: Evolve HearthAV from an *alerts-only developer preview* into a **true fire-and-forget, zero-lockout, enterprise-free Linux distribution defender against nation-state APTs** without cloud dependencies or an external SOC.

---

## Executive Summary

HearthAV 4.1 already possesses unusually strong foundational primitives for an open-source Linux defender: CO-RE eBPF LSM hooks (`gate.bpf.c`, `net_lsm.bpf.c`, `self.bpf.c`), atomic nftables policy compilation (`hearth-netlink`), hash-chained tamper-evident SQLite ledgers (`ledger.py`, `hearth-ledger`), reversible hash-bound quarantine (`vault.py`), cgroup v2 isolation (`hearth-contain`), and a high-throughput Rust behavioral fusion engine (`hearth-fusion`, median 0.99–1.12% single-core CPU on 60k synthetic events).

However, our deep line-by-line audit of [DEFENSE-AUDIT.md](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/DEFENSE-AUDIT.md), [response.py](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/response.py), [monitor.py](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/monitor.py), [service.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bins/hearthd/src/service.rs), and [compile.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-netlink/src/compile.rs) (along with their supporting kernel, systemd, trust, and packaging layers) reveals **11 critical architectural gaps** preventing fire-and-forget deployment:

1. **Async Scan-After-Exec Race & Post-Hoc Pause-Then-Resume Bug**: `monitor.py` scans files asynchronously after `inotify` events, while `response.py` defaults off (`preferences.py`), excludes heuristics/PUA/archives/scripts/non-Downloads paths, and in `drain()` calls `handle()` with `keep_paused=False, terminate_on_confirm=False`—meaning an already-running ELF malware process is paused for 5 seconds while its file is moved, and then **resumed with `SIGCONT`**.
2. **Binary Lockout-vs-Alert Cliff**: Static kernel LSM rules enforce hard `EPERM` on narrow literal paths (max 16 grants, 8 interpreters per UID), whereas all behavioral and YARA-X detections (`hearth-fusion`, `EarlyReview`, `FastWorker`, `adaptive.py`) are **advisory-only** in managed mode—with 5,120 benign-overlap advisories per 128k-event replay demonstrating why naive auto-blocking would cause severe lockouts.
3. **Firewall Egress Cliff & Set-Size Mismatch**: `Balanced`/`Public`/`Server` default `host_output` to `accept` (with empty C2 feeds), whereas `Strict`/`Lockdown` default `host_output` to `drop`; `recovery()` globally exposes TCP port 22 and permits all outbound traffic, while `local_recovery()` blacks out all networking; and `compile.rs` allocates `size 250000` nftables sets despite `MAX_LIVE_ELEMENTS = 16_384` to prevent OOM.
4. **Multi-Account Fragmentation & Memory Explosion**: `hearthd` enrolls up to 64 UIDs, `installer.py` manages 1 boot scanner, `guard.py` checks 18 units, `lsm/policy.h` hardcodes English literal `Downloads/` paths and 16-grant/8-interpreter arrays, and per-user ClamAV daemons do not scale across multi-user machines.
5. **Boot, Crash, Root-Bypass & Alert-Loss Continuity Failures**: `hearthd.service` has no early-boot barrier before networking/logins; `FileDescriptorStoreMax=512` drops all BPF links on `StartLimitBurst=3` terminal failure while `hearth-recovery.service` restores only nftables; `self.bpf.c` unconditionally exempts `uid == 0` (leaving root-level APTs free to kill `hearthd`, tamper with `/etc/hearthd`, or load rogue BPF programs); and `Desktop.rows` (32-slot FIFO) silently evicts unsent denial alerts during bursts.

This blueprint defines a **three-pillar architecture** (`HearthGate` sub-5ms pre-exec staging, a mathematically bounded 5-tier autonomous response matrix, and a unified multi-account/anchor-protected offline-trusted lifecycle) backed by **three falsifiable R&D hypotheses (`H16..H18`)** ready for Red-vs-Blue validation.

---

## Part 1: Deep Codebase Audit & Gap Matrix

### 1.1 File-by-File Forensic Findings

| Audited File | Exact Location | Observed Behavior & Defect | Fire-and-Forget / APT Risk |
| :--- | :--- | :--- | :--- |
| [monitor.py](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/monitor.py) | [L802–L838](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/monitor.py#L802-L838), [L147–L197](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/monitor.py#L147-L197), [L240–L315](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/monitor.py#L240-L315) | Uses unprivileged `inotify` post-write events feeding async Python `Queue` (25k live cap) and `EarlyReview` (2k cap). `FastWorker` (`hearth-scan-worker`, 2s socket timeout) only emits `"review"` advisories and is disabled in `OnDemand` when managed (`require_full_scan()`). | **P0 Scan-After-Exec Race**: An APT dropper or script can write, execute, harvest credentials, exfiltrate, and unlink itself in <50 ms—long before ClamAV or `EarlyReview` finishes. |
| [monitor.py](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/monitor.py) | [L34–L41](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/monitor.py#L34-L41), [L704–L713](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/monitor.py#L704-L713) | `literal_downloads()` requires exact `~/Downloads` match; non-English XDG locales (`~/Téléchargements`, `~/Descargas`) fail `lsm_scope` check and lose kernel coverage. | **P0 Silent Localization Gap**: Non-English Linux desktop installations degrade to unguarded Downloads execution. |
| [response.py](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/response.py) | [L44–L71](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/response.py#L44-L71), [L252–L336](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/response.py#L252-L336), [L480](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/response.py#L480), [L559](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/response.py#L559) | `eligible()` restricts action strictly to non-heuristic, non-PUA ClamAV signatures, inside `response_root()`, excluding 14 archive/image suffixes. `pause_process` only triggers for native ELFs (`native == True`), ignoring Python/Bash/Node scripts. Critically, `drain()` at [L559](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/response.py#L559) invokes `handle()` without `keep_paused=True` or `terminate_on_confirm=True`, so `pause_matching()` sends `SIGSTOP` for 5s and then **resumes (`SIGCONT`) confirmed malware**! | **P0/P1 Ineffective Containment**: Zero autonomous defense against novel APTs, scripts, archives, or non-Downloads drops; active ELF implants continue executing in memory after their on-disk file is moved to the vault. |
| [response.py](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/response.py) | [L37–L42](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/response.py#L37-L42), [L603–L650](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/response.py#L603-L650), [L697–L764](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/response.py#L697-L764) | Requires a second cold or warm `ClamAV` engine per account (`START_BYTES = 2 GiB`, `RESERVE_BYTES = 512 MiB`) and relies on a desktop relay pipe (`--warm`) or systemd timer (`--managed`) within a 180s TTL. | **P1 Headless/Multi-User Scalability Failure**: High RAM tax per account (~2 GiB headroom required) and 180s expiry windows where stalled verifiers abandon containment. |
| [service.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bins/hearthd/src/service.rs) | [L464–L479](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bins/hearthd/src/service.rs#L464-L479), [L888–L933](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bins/hearthd/src/service.rs#L888-L933), [delivery.rs:L40–L66](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bins/hearthd/src/delivery.rs#L40-L66) | `Desktop.rows` is a single 32-entry FIFO `VecDeque`. Under event bursts, newer rows pop older unsent denials (`evicted_unsent`), and `serve_desktops` relies on unacknowledged snapshot polling (`alerts-v2`). | **P1 Unresolved Missing-Alert Bug**: Directly explains [DEFENSE-AUDIT.md:L186–L190](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/DEFENSE-AUDIT.md#L186-L190) where a verified Strict UDP denial vanished before desktop polling saw it. |
| [service.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bins/hearthd/src/service.rs) | [L1040–L1075](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bins/hearthd/src/service.rs#L1040-L1075), [L1387–L1426](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bins/hearthd/src/service.rs#L1387-L1426), [L1447–L1506](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bins/hearthd/src/service.rs#L1447-L1506) | File policy is skipped for any UID without `grants-<uid>` in non-managed mode. High-signal privileged APT events (`memfd_exec`, `ptrace`, `vm_writev`, `io_uring`, `kernel_module`, `protect.rogue_bpf`) are **audit-only** with a 60s-throttled unattributed notice. Managed mode disables `Applications.contain` ([applications.rs:L163](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bins/hearthd/src/applications.rs#L163)). | **P0/P1 Zero Autonomous APT Containment**: Enrolled accounts can have `file_policy=false`; root/system-UID APT primitives trigger zero containment; behavioral Major Alarms cannot autonomously freeze or sandbox unzoned processes. |
| [compile.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-netlink/src/compile.rs) | [L23–L25](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-netlink/src/compile.rs#L23-L25), [L270–L275](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-netlink/src/compile.rs#L270-L275), [L347–L375](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-netlink/src/compile.rs#L347-L375), [L387–L427](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-netlink/src/compile.rs#L387-L427) | `Balanced`/`Public`/`Server` set `host_output` policy `accept` (only blocking `@c2_4`/`@c2_6`, which ship empty). `Strict`/`Lockdown` drop all unmatched outbound. Sets hardcode `size 250000` despite `MAX_LIVE_ELEMENTS = 16_384` ([lib.rs:L30](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-netlink/src/lib.rs#L30)). `recovery()` opens global TCP/22 + unrestricted output; `local_recovery()` blocks all non-loopback traffic. | **P0 Egress Cliff & Recovery Trade-off**: Everyday users must choose between wide-open outbound C2 exfiltration (`Balanced`) or breaking everyday apps (`Strict`), and recovery either exposes SSH globally or prevents package/repair access. |
| [DEFENSE-AUDIT.md](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/DEFENSE-AUDIT.md) + [hearthd.service](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/system/hearthd.service) + [self.bpf.c](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/self.bpf.c) | [DEFENSE-AUDIT.md:L51–L68](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/DEFENSE-AUDIT.md#L51-L68), [hearthd.service:L3–L8, L26–L27, L60](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/system/hearthd.service#L3-L60), [self.bpf.c:L14–L49](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/self.bpf.c#L14-L49) | `hearthd.service` lacks `Before=network-pre.target systemd-user-sessions.service`; `FileDescriptorStoreMax=512` releases all BPF links on terminal failure (`StartLimitBurst=3`) while `hearth-recovery.service` restores only nftables; `self.bpf.c:L22` exempts `uid == 0` unconditionally and only *audits* `BPF_PROG_LOAD`; pre-existing write FDs/mmaps survive arming. | **P0/P1 Continuity & Root-APT Tamper Gap**: Early-boot race before protection loads; crash-loop strips kernel LSM protection completely; any `uid == 0` APT bypasses self-defense and can load rogue BPF LSM/kprobe implants. |
| [gate.bpf.c](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/gate.bpf.c) + [managed.py](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/managed.py) + [generation.py](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/generation.py) | [gate.bpf.c:L18–L21](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/gate.bpf.c#L18-L21), [managed.py:L74–L80, L158](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/managed.py#L74-L158), [generation.py:L58–L79, L137](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/generation.py#L58-L137) | Hard limits of 16 app grants and 8 interpreters per UID in fixed `struct policy` (1,056 bytes). `managed.py` hardcodes `dpkg-query` (Debian-only) and breaks pinned SHA-256 grants on routine OS updates. `generation.py` shells out to `openssl` and enforces wall-clock 90-day expiry with no TPM anti-rollback. | **P0 Distro & Upgrade Friction**: Breaks on Fedora/Arch/immutable distros, overflows realistic interpreter rosters, and forces manual re-signing after ordinary `apt`/`dnf` upgrades. |

### 1.2 Quantifying the Existing False-Positive vs. Containment Tension

From [DEFENSE-AUDIT.md:L133–L150](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/DEFENSE-AUDIT.md#L133-L150):
- On the 128,000-event synthetic replay (`core_replay.py`), `hearth-fusion` emitted **13,312** intended positive advisories alongside **5,120** benign-overlap advisories (2,048 credential+network, 1,024 local DNS, 1,024 document burst, 1,024 persistence).
- On a tiny 281-file Pop!_OS clean sample, Python's standard library `/usr/lib/python3.10/ftplib.py` triggered a heuristic credential-store + outbound-transfer review.
- Meanwhile, [hearth-scan-worker/src/main.rs:L352–L356](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bins/hearth-scan-worker/src/main.rs#L352-L356) collapses all 18 YARA-X rules (from deterministic `elf_direct_syscall_shellcode` down to noisier script heuristics like `script_npm_preinstall_dropper`) into a single undifferentiated `b"review"` byte string.

**Core Architectural Lesson**: True fire-and-forget defense cannot be achieved by merely flipping `auto_quarantine=True` or turning every advisory into `EPERM`. It requires **structural separation of trust planes**, **sub-5ms synchronous pre-exec inspection for untrusted origins**, **calibrated multi-tier autonomy with mathematically bounded lockout risk**, and **self-healing kernel continuity**.

---

## Part 2: Pillar 1 — Closing the Async Scan-After-Exec Race (`HearthGate`)

To eliminate the window between file drop and first instruction execution without degrading interactive Linux desktop latency or risking OS deadlocks, we replace the disconnected `monitor.py` (`inotify`) + `exec-gate/gate.c` (path-only `FAN_OPEN_EXEC_PERM`) + `response.py` (post-exec ClamAV) pipeline with **HearthGate**: a two-stage synchronous pre-exec architecture built natively in eBPF LSM + Rust.

### 2.1 Architecture Overview

```mermaid
flowchart TD
    Exec["execve / mmap(PROT_EXEC) / interpreter open()"] --> LsmGate["Stage 0: eBPF LSM Fast-Path (gate.bpf.c)"]
    LsmGate -->|"Inode in exec_verdict_cache (ALLOW_PKG or ALLOW_SCANNED)"| FastAllow["Permit (< 5 us, zero userspace hop)"]
    LsmGate -->|"Inode in exec_verdict_cache (DENY) or memfd/W^X violation"| FastDeny["Sync EPERM + Priority Alert Ring"]
    LsmGate -->|"Cache Miss on Untrusted / Origin-Tainted Inode"| FanGate["Stage 1: Scoped fanotify Pre-Exec Broker (hearth-gated)"]
    FanGate -->|"SCM_RIGHTS O_RDONLY FD"| ProbePool["Pre-Warmed Rust HearthProbe Pool (seccomp + Landlock)"]
    ProbePool --> TierA["Tier A (< 0.5 ms): BLAKE3/SHA-256 + Signed IOC/Pkg Bloom + ELF/Magic Header"]
    TierA -->|"Known Good Pkg"| CacheAllow["Populate exec_verdict_cache + FAN_ALLOW"]
    TierA -->|"Exact Malicious Hash"| CacheDeny["Populate exec_verdict_cache + FAN_DENY + Vault"]
    TierA -->|"Unknown"| TierB["Tier B (0.5 - 3.5 ms): Structured YARA-X + Syscall/AST Taint + Packer/Entropy"]
    TierB -->|"Clean (Score < tau_1)"| CacheAllow
    TierB -->|"High Confidence Threat (Tier 3/4)"| CacheDeny
    TierB -->|"Ambiguous or > 5 ms Soft Budget"| HoldDecision["50 ms Hard Ceiling Check"]
    HoldDecision -->|"Resolved <= 50 ms"| TierB
    HoldDecision -->|"Unresolved at 50 ms"| FailSafe["FAN_DENY (Stage Hold) or T2 Sandbox Redirect + Async Tier C Deep Scan"]
    FailSafe --> AsyncTierC["Tier C (Async): Full Archive Unpack + ClamAV + Offline Micro-Sandbox"]
```

### 2.2 Stage 0: Kernel eBPF LSM Fast-Path & Write-Invalidated Verdict Cache

1. **In-Kernel `exec_verdict_cache` (`BPF_MAP_TYPE_LRU_HASH`, 65,536 entries)**:
   - Key: `{ dev: u32, ino: u64, ctime_sec: u64, ctime_nsec: u32, policy_gen: u32, engine_gen: u32 }`.
   - Value: `{ verdict: u8, confidence_tier: u8, flags: u16, expires_boot_ns: u64 }` where `verdict` $\in$ `{ALLOW_PKG, ALLOW_SCANNED, DENY, SANDBOX_ONLY}`.
   - **Atomic Write-Invalidation**: Any `lsm/file_open` with `FMODE_WRITE | O_TRUNC`, `lsm/path_truncate`, `lsm/inode_setattr` (mode/size change), or `lsm/path_rename` on a cached `(dev, ino)` immediately deletes its `exec_verdict_cache` entry in-kernel—making TOCTOU overwrite-after-scan impossible.
2. **Origin-Taint Propagation (`BPF_MAP_TYPE_INODE_STORAGE`)**:
   - Instead of relying solely on hardcoded English path prefixes (`Downloads/`, `Desktop/`), attach a 16-byte taint struct `{ origin_class: u8, writer_uid: u32, taint_ts: u64 }` directly to inodes via `bpf_inode_storage_get()` whenever an untrusted ingress process (browsers, mail/chat clients, `curl`/`wget`, archive extractors `tar`/`unzip`/`7z`, or copies from `/media`, `/run/media`) creates or writes a regular file.
   - Taint persists across `rename()`, `link()`, and bind-mounts—completely closing the rename-out-of-Downloads and localized-folder evasion gaps (`DEFENSE-AUDIT.md:59`, `lsm/policy.h:68`).
   - Optionally mirror the taint tag to `security.hearth.origin` xattr asynchronously so taint survives reboot on ext4/XFS/Btrfs.
3. **Zero-Overhead Distro Provenance Fast-Path**:
   - Verified root-owned, non-writable package binaries under `/usr` (and `fs-verity`-enabled files where supported) are pre-seeded into `pkg_allow_inodes` (`BPF_MAP_TYPE_HASH`, 32,768 entries) by `hearthd` at boot and refreshed atomically on package-manager hooks.
   - Stage 0 returns `0` in **< 5 µs** for all verified distro executables without ever waking userspace.

### 2.3 Stage 1: Scoped Pre-Exec Broker (`hearth-gated`) + Interpreter Coverage

1. **Native Binaries & Shared Libraries (`FAN_OPEN_EXEC_PERM`)**:
   - `hearth-gated` opens a `fanotify` group (`FAN_CLASS_PRE_CONTENT | FAN_NONBLOCK | FAN_CLOEXEC`, read-only FD delivery) covering user home mounts, `/tmp`, `/var/tmp`, `/dev/shm`, and removable media mounts (`/media`, `/run/media`).
   - Crucially, read-only system mounts or `/usr`, `/lib`, `/proc`, `/sys`, `/run/hearthd` receive `FAN_MARK_IGNORED_MASK | FAN_MARK_IGNORED_SURV_MODIFY` (or are on separate mount namespaces/subtrees excluded from marking), ensuring core OS binaries **never** queue onto the fanotify ring.
   - For Linux ≥ 6.14 kernels supporting `AT_EXECVE_CHECK` / `EXECVEAT_CHECK`, extend coverage automatically to dynamic loader (`ld.so`) shared-object maps and script-interpreter exec checks.
2. **Closing the Interpreter Script Gap (`python3`, `bash`, `node`, `perl`, `ruby`, `php`, `sh`)**:
   - Because `bash evil.sh` or `python3 dropper.py` opens the script with `O_RDONLY` rather than `execve`, `FAN_OPEN_EXEC_PERM` alone does not fire.
   - **Solution**:
     - Expand `gate.bpf.c`'s interpreter registry from the fixed 8-slot `rule->readers[8]` array to a BPF hash map `interpreter_inodes` (256 entries, covering all installed shells/runtimes).
     - On `FAN_OPEN_PERM` scoped strictly to origin-tainted directories/mounts (or `BPF_MAP_TYPE_INODE_STORAGE`-tainted files), `hearth-gated` checks whether `event->pid`'s `/proc/<pid>/exe` inode is in `interpreter_inodes` (O(1) cached lookup by `(pid, start_time)`). Non-interpreter reads (e.g., file manager thumbnailers, editors, backups) receive immediate `FAN_ALLOW` in `< 20 µs`; interpreter opens of unverified/tainted scripts synchronously enter the sub-5ms `HearthProbe` pipeline!
     - Complement with `gate.bpf.c` `lsm/bprm_check_security` + `lsm/mmap_file` (`PROT_EXEC`) blocking anonymous `memfd_create` execution and `W^X` transitions from untrusted lineages synchronously in-kernel.

### 2.4 Sub-5ms Native Rust Deep Probe (`HearthProbe` Worker Pool)

Evolve [hearth-scan-worker/src/main.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bins/hearth-scan-worker/src/main.rs) from a single-threaded, binary-verdict (`review`/`no-match`) 18-rule worker into a **pre-warmed N-worker Rust pool** (`N = clamp(num_cpus / 2, 2, 4)`), each isolated with `PR_SET_NO_NEW_PRIVS`, `seccomp-bpf` (allowing only `read`, `pread64`, `fstat`, `mmap(PROT_READ)`, `recvmsg`, `sendmsg`, `clock_gettime`), Landlock (zero filesystem paths), and `RLIMIT_AS` memory caps:

| Stage | Latency Budget | Operations Executed on Kernel-Pinned `O_RDONLY` FD | Structured Output |
| :--- | :--- | :--- | :--- |
| **Tier A (Fast Structural & Hash)** | **0.1 – 0.5 ms** | 1. Bounded `pread` (first 64 KiB + tail 16 KiB + ELF headers).<br>2. BLAKE3 / SHA-256 (for files ≤ 4 MiB; streaming partial + full hash queued if larger).<br>3. In-memory Cuckoo/Bloom lookup against signed distro package-digest set & offline threat hash DB.<br>4. ELF anomaly checks (unusual `PT_LOAD` RWX, stripped + raw `syscall`/`int 0x80` gadgets, corrupted section tables, UPX/packed headers). | `{ verdict, sha256, file_type, is_pkg_verified, exact_ioc_hit, structural_flags }` |
| **Tier B (Deep Static Probe)** | **0.5 – 3.5 ms** (≤ 16 MiB cap) | 1. Compiled `yara-x` ruleset returning **structured rule IDs + rule tier (`DETERMINISTIC` vs `HEURISTIC`) + confidence weight** (fixing the coarse `b"review"` bottleneck).<br>2. Lightweight bounded deobfuscator & capability-graph extractor for scripts (1-pass base64/hex/zlib/eval unwrap up to 256 KiB, detecting credential-path + network-sink or walk+crypto+unlink patterns).<br>3. Calibrated static nonconformity score $p_S \in [0, 1]$. | `{ rule_hits[], capability_graph, p_S, confidence_tier, scan_ms }` |
| **Tier C (Async Deep Escalation)** | **Async (50 ms – 15 s)** | Triggered **off the critical path** for ambiguous (`HOLD`), oversized (> 16 MiB), or nested archive files: full archive extraction inside memory-capped Landlock worker, full ClamAV signature scan (shared single system daemon), and optional offline micro-sandbox execution (`hearth-contain`). | Updates `exec_verdict_cache`, resolves pending staging hold, or triggers T3/T4 vaulting. |

### 2.5 Mathematically Bounded Fail-Safe Timeouts & Anti-Deadlock Guarantees

Every synchronous pre-exec wait creates an availability risk if the userspace broker stalls. HearthGate enforces **four layered anti-deadlock invariants**:

1. **Soft/Hard Per-Event Deadlines**:
   - Soft budget: **5.0 ms** (Tier A + Tier B target p99).
   - Hard ceiling: **50.0 ms** per event (enforced via `timerfd` + worker cancellation/epoch tracking). If a worker exceeds 50 ms on a pathological/adversarial file (e.g., regex/decompression zip-bomb), the broker immediately terminates and respawns that worker while replying to the kernel.
2. **Never Turn a Timeout Into a Clean Verdict** (enforcing [DEFENSE-AUDIT.md:L79](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/DEFENSE-AUDIT.md#L79)):
   - On a 50 ms hard timeout for an **untrusted/origin-tainted** file, `hearth-gated` returns `FAN_DENY` (`EPERM`) with a `"HOLD_PENDING"` status—never `FAN_ALLOW`—queues Tier C asynchronously, and shows a non-blocking desktop toast: *"Still verifying `payload.bin` in the background; we will notify you as soon as it is safe to open."*
3. **Dedicated Rescue Thread & Kernel Hang Immunity**:
   - An independent in-process watchdog thread monitors the main broker loop heartbeat every **500 ms**; systemd enforces `WatchdogSec=4s` with `SIGKILL`.
   - If `hearth-gated` dies, the Linux kernel **immediately closes the fanotify FD and releases all blocked processes** (guaranteeing zero permanent hang).
4. **Zero-Gap Fallback Posture**:
   - While `hearth-gated` restarts (< 150 ms), the independently anchored eBPF LSM `gate.bpf.c` remains active and automatically reads a `broker_alive` atomic flag in its BPF map. If `broker_alive == 0` for > 2s, `gate.bpf.c` falls back to **fail-closed strictly for origin-tainted/Downloads/tmp/memfd execution** while permitting all verified distro binaries and previously cached clean executables.

---

## Part 3: Pillar 2 — Confidence-Tiered Autonomous Response Matrix & Bounded False-Lockout Guarantees

### 3.1 Separating Evidence Channels (Preventing Benign-Overlap Lockouts)

Directly addressing [DEFENSE-AUDIT.md:L85, L139–L148](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/DEFENSE-AUDIT.md#L85), HearthAV must never feed raw uncalibrated advisories or learned anomalies into blocking actions. Every candidate event is evaluated across **four orthogonal evidence channels**:

| Channel | Symbol | Sources | Reliability Property |
| :--- | :---: | :--- | :--- |
| **Deterministic Invariants** | $D$ | Signed non-heuristic IOC hashes (ClamAV/BLAKE3); kernel LSM invariant breaches (ungranted `.ssh`/`.gnupg`/`key4.db` read, `self.bpf.c` tamper, `memfd_exec` from untrusted lineage, signed C2 IP match); multi-clause impossible-in-benign static proofs (e.g., raw `syscall` `memfd_create` + `execveat` in unsigned non-distro ELF). | Near-zero FP by construction; independent of ML/learning state. |
| **Static/Morphological Probe** | $p_S \in [0, 1]$ | Rust `HearthProbe` (weighted YARA-X tier, deobfuscated capability graph, ELF structural anomalies, origin taint). | Calibrated on held-out Linux distro + user-file corpora; zero runtime latency. |
| **Runtime Behavioral Fusion** | $p_B \in [0, 1]$ | `hearth-fusion` 7 stateful rules + `BehaviorTracker` + multi-tactic lineage correlation. **Strictly gated on `telemetry_healthy == true`** (zero `sensor.telemetry_loss`, zero `coverage_errors`). | Captures living-off-the-land and zero-day APTs that evade static scanning. |
| **Provenance Modulator** | $\pi$ | Distro package ownership (`dpkg`/`rpm`/`pacman`/`fs-verity`), root-owned non-writable `/usr`, origin taint (`browser`/`mail`/`chat`/`removable`), user/admin explicit signed override. | Eliminates `ftplib.py`-class false positives on distro files; elevates caution on internet-origin drops. |

### 3.2 The 5-Tier Autonomous Response Matrix

| Tier | Mode | Trigger Criteria | Autonomous Kernel + Userspace Action | Reversibility & UX |
| :---: | :--- | :--- | :--- | :--- |
| **T4** | **Deterministic Block & Immediate Containment** | **(a)** $D = \text{true}$ (exact verified threat signature, kernel LSM invariant violation, signed C2 hit, or self-defense tamper); **OR**<br>**(b)** Origin-tainted non-packaged artifact ($\pi = \text{untrusted}$) with **dual-channel corroboration**: $(p_S \ge \tau_{S,4} \land p_B \ge \tau_{B,4})$ across $\ge 2$ MITRE tactics (e.g., credential access + external connect, or Documents burst encryption). | 1. **Pre-exec**: Sync `FAN_DENY` / BPF `-EPERM`.<br>2. **In-flight**: Freeze process cgroup (`cgroup.freeze=1`), kill active sockets via `sock_kill.bpf.c` (`terminate_quarantined`), terminate confirmed hostile processes (**fixing `response.py:L559`'s pause-then-resume bug**).<br>3. **Artifact**: Atomic `renameat2(RENAME_NOREPLACE)` into `hearth-vaultd` (mode `0400`).<br>4. **Forensics**: Emit signed incident bundle + priority alert. | **100% Reversible**: File is never deleted; 1-click GUI/TTY restore re-verifies SHA-256 and logs override. Freeze/kill never applies to $\mathcal{E}_{\text{sys}}$. |
| **T3** | **Reversible Quarantine** | Verified signature match on quiescent file (including outer-archive hold or extracted member), **OR** origin-tainted non-packaged file ($\pi = \text{untrusted}$) with calibrated $p_S \ge \tau_{S,3}$ (99.5%+ precision tier) without active process. | 1. Atomic hash-bound move to `hearth-vaultd` (headless, works across all 64 UIDs without live desktop session).<br>2. Insert `DENY` entry into `exec_verdict_cache`.<br>3. Notify user with plain-language reason + 1-click "Restore" button. | **100% Reversible**: Instant 1-click restore; user reversal increments rule FP counter for the circuit breaker. |
| **T2** | **Transparent Sandbox Isolation** | Medium-high static suspicion ($p_S \in [\tau_{S,2}, \tau_{S,3})$) on untrusted origin, **OR** first-seen unsigned script/binary from browser/mail/removable with unknown Tier-C verdict, **OR** single-channel `hearth-fusion` Major Alarm on a non-system user app where hard-killing risks data loss. | 1. Bind/launch workload inside ephemeral `hearth-contain` scope (cgroup v2 + Landlock + seccomp + private `/tmp`).<br>2. Deny reads to `.ssh`, `.gnupg`, `.aws`, browser profiles; deny writes to `Documents` and `Startup`; default egress **offline** (or DNS-gated allowlist).<br>3. Run Tier-C deep inspection asynchronously. | **Zero Workflow Lockout**: User can inspect document or run tool safely; 1-click "Trust & Run Normally" promotes out of sandbox after review. |
| **T1** | **Hold-for-Scan Staging** | Pre-exec `exec_verdict_cache` miss on untrusted/origin-tainted file, Tier-B > 5 ms timeout (up to 50 ms hard cap), or password-protected/unscannable archive. | 1. Hold up to 50 ms for Tier A+B.<br>2. If unresolved at 50 ms: return `FAN_DENY` (`HOLD_PENDING`), launch async Tier C, and **auto-release** into `exec_verdict_cache` (`ALLOW_SCANNED`) immediately if clean (or escalate to T2/T3 if suspicious/unscannable). | **Auto-Clearing**: User sees progress toast; unscannable documents offer T2 isolated offline viewer. |
| **T0** | **Alert-Only & Telemetry Enrichment** | Low-confidence heuristics ($p_S < \tau_{S,2}$), statistical-only drift (`fusion.slow_drift`, `adaptive.py`), benign-overlap advisories, any distro-packaged binary ($\pi = \text{distro\_pkg}$) lacking deterministic proof, or **any event while `host.degraded == true`**. | 1. Append to hash-chained ledger (rate-limited for noisy advisories).<br>2. Route to lossy `info_rows` ring (never crowding out T2–T4 priority alerts).<br>3. Feed into 24-hour delayed-commitment baseline learning (only when `telemetry_healthy == true`). | **Zero Disruption**: Never blocks, pauses, freezes, or moves files. |

### 3.3 Mathematically Bounded False-Lockout Guarantees

To meet and formalize the [DEFENSE-AUDIT.md:L255](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/DEFENSE-AUDIT.md#L255) release gate (**zero irreversible mistakes or lockouts, and a one-sided 95% upper bound below 1 mistaken automatic containment per 1,000 device-days**), we enforce **three formal guarantees**:

#### Guarantee 1: Structural Zero-Lockout Exclusion Set ($\mathcal{E}_{\text{sys}}$)
Define the invariant system-liveness set $\mathcal{E}_{\text{sys}}$:
$$\mathcal{E}_{\text{sys}} = \{\text{PID 1}, \text{kthreads}, \text{systemd-*}, \text{PAM/login/getty}, \text{sshd/polkit/sudo}, \text{display-manager}, \text{accessibility (orca/at-spi)}, \text{DHCP/DNS/NM}, \text{pkg-managers}, \text{hearth-*}\}$$
Every member of $\mathcal{E}_{\text{sys}}$ verified by root-owned distro package provenance ($\pi = \text{distro\_pkg}$) is **structurally exempt** from synchronous fanotify waits and from autonomous T3/T4 containment:
$$\forall x \in \mathcal{E}_{\text{sys}} \cap \Pi_{\text{distro\_pkg}}, \quad \Pr[\text{AutonomousLockout}(x)] \equiv 0$$
*(Note: If a member of $\mathcal{E}_{\text{sys}}$ is tampered with on disk, its package digest fails—removing it from $\Pi_{\text{distro\_pkg}}$—while `self.bpf.c` and `hearth-recovery` preserve console/safe-mode access. If a legitimate $\mathcal{E}_{\text{sys}}$ binary is exploited in memory to spawn a child or touch `.ssh` via shell/memfd, the child/untrusted payload is NOT in $\mathcal{E}_{\text{sys}}$ and IS contained!)*

#### Guarantee 2: Split-Conformal Calibration & Clopper-Pearson Upper Confidence Bound
For non-$\mathcal{E}_{\text{sys}}$ files and processes, thresholds $\tau_{S,3}, \tau_{S,4}, \tau_{B,4}$ are set via **split-conformal calibration** over an independently held-out, time-separated benign Linux corpus $\mathcal{D}_{\text{cal}}$ of size $N \ge 50{,}000$ (spanning system libraries like `ftplib.py`, developer builds, browsers, productivity suites, and benign-overlap workloads). Setting $\tau_k$ to the $\lceil (N+1)(1 - \alpha_k) \rceil / N$ empirical quantile of nonconformity scores ensures that under exchangeability:
$$\Pr[\text{Score}(X_{\text{benign}}) \ge \tau_k] \le \alpha_k + \frac{1}{N+1}$$
For promotion across $M$ field device-days observing $k$ mistaken T3/T4 containments, the exact Poisson/Clopper-Pearson one-sided $(1 - \delta)$ upper confidence bound on true false-containment rate $\lambda$ (per device-day) is:
$$\lambda_{\text{UCB}}(k, M; \delta) = \frac{\chi^2_{2(k+1),\, 1-\delta}}{2M}$$
At $\delta = 0.05$ and $M = 10{,}000$ device-days, enforcing $\lambda_{\text{UCB}} < 10^{-3}$ requires $k \le 5$ mistaken containments total ($\chi^2_{12, 0.95}/20000 = 21.026/20000 = 1.05 \times 10^{-3}$ for $k=5$; for $k \le 4$, $\chi^2_{10, 0.95}/20000 = 18.307/20000 = 0.915 \times 10^{-3} < 10^{-3}$). Thus **$k \le 4$ over 10,000 device-days** (or $k = 0$ over 3,000 device-days: $2.996/3000 = 0.998 \times 10^{-3}$) is the exact mathematical promotion gate.

#### Guarantee 3: Self-Healing Runtime Circuit Breaker (Distribution-Shift Immunity)
Even conformal bounds can be stressed by sudden real-world distribution shift (e.g., an upstream distro update or novel benign compiler toolchain). We therefore enforce a **two-level runtime circuit breaker** inside `hearthd`:
1. **Per-Rule Auto-Demotion**: Every T3/T4 action records the triggering `rule_id`. If a user executes 1-click reversible undo ("Restore Mistaken Block") **$\ge 2$ times within 24 hours** for the same `rule_id` (or signature family), `hearthd` **automatically demotes that `rule_id` from T3/T4 to T2 (Sandbox) or T0 (Alert-Only)** for 7 days (or until a newer signed ruleset supersedes it) and logs `policy.rule_demoted`.
2. **Global Burst Cap**: Generalizing `response.py:L38` (`LIMIT = 8` / 180s), cap autonomous T3/T4 actions on distinct *non-exact-hash* detections to **5 actions per 5 minutes per UID** (and **15 host-wide**). Exceeding the burst cap switches subsequent non-deterministic triggers to **T2 Sandbox** and surfaces a prominent health notice—mathematically bounding worst-case false-positive blast radius even under a catastrophic bad update, with zero SOC intervention required.

### 3.4 Closing the Firewall Egress Cliff (`compile.rs` Evolution)

To resolve [compile.rs:L265–L427](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-netlink/src/compile.rs#L265-L427) and [DEFENSE-AUDIT.md:L91–L99](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/DEFENSE-AUDIT.md#L91-L99):

1. **New Default Profile: `GuidedStrict` (Workload-Tiered Egress)**:
   - **Inbound**: Default `drop` (unsolicited), preserving RFC 4890 ICMPv6/ICMPv4, DHCP, explicit LAN/VPN services, and escalating SSH/scan rate-guards (`compile.rs:L120–L151`).
   - **Outbound (Tiered via `net_lsm.bpf.c` + `compile.rs`)**:
     - Signed C2/phishing sets (`@c2_4`, `@c2_6`): **always `drop`**.
     - Distro-verified desktop & system workloads (`browser`, `updater`, `mail`, `chat`, system daemons): permitted outbound TCP/UDP 53/80/443/853 + declared endpoints, subject to local signed domain/URL reputation checks (`hearth-feed`) and DNS-TTL enforcement (`hearth-dns`).
     - **Origin-tainted, unsigned, or interpreter-spawned workloads** (e.g., a downloaded binary or script from `Downloads`/`/tmp`): **default outbound `drop` (`STRICT_DENY`)** via `net_lsm.bpf.c` checking process taint inherited across `fork`/`exec`—stopping reverse shells and C2 beacons out of the box with **zero breakage to normal user apps**!
2. **Dynamic Set Right-Sizing**: Replace the hardcoded `size 250000` in [compile.rs:L24](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-netlink/src/compile.rs#L24) with `let cap = count.saturating_mul(2).clamp(1024, MAX_LIVE_ELEMENTS);` so nftables set allocations stay strictly bounded within the `16,384`-element memory envelope.
3. **Scoped Safe-Recovery Profile**: Replace `recovery()`'s global `tcp dport 22 accept` + `output policy accept` ([compile.rs:L408–L427](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-netlink/src/compile.rs#L408-L427)) with `scoped_recovery(mgmt_cidrs, repair_cidrs)`:
   - Inbound: `drop` all except loopback + explicitly enrolled management CIDRs (if any—never `0.0.0.0/0` SSH by default).
   - Outbound: `drop` all except loopback + DHCP + DNS + TCP/443 strictly for processes in `hearth-repair.slice` (enabling offline/online distro package repair without exposing the host to C2).

---

## Part 4: Pillar 3 — Multi-Account Coverage, Continuity, Offline Trust & Zero-SOC Recovery

### 4.1 Unified Multi-Account Architecture (1 Daemon, 64+ Accounts, <200 MiB RAM)

| Dimension | Current 4.1 State (Audited) | Next-Gen Fire-and-Forget Architecture |
| :--- | :--- | :--- |
| **Account Roster** | Split across `/etc/hearthd/enroll` (64 UIDs), `installer.py` (1 user), `guard.py` (18 units). | **Single Authoritative Roster** managed by `hearthd` + `systemd-logind`/`pam_hearth` hook: dynamically enrolls all interactive UIDs (`1000..59999`), resolves localized XDG folders (`user-dirs.dirs`), and handles `fscrypt`/`systemd-homed` unlock before session launch. |
| **File Policy Parity** | UIDs without `grants-<uid>` silently run with `file_policy = false` ([service.rs:L1041](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bins/hearthd/src/service.rs#L1041)). | Signed **baseline distro grant profile** applied automatically to every enrolled account on day 1; no account can report "healthy" without verified file + network enforcement. |
| **Kernel Map Limits** | Fixed `struct policy`: max 64 users, 16 grants/UID, 8 interpreters ([gate.bpf.c:L18–L21](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/gate.bpf.c#L18-L21)). | **Scalable BPF Hash Maps**: `grant_map[(uid, dev, ino)] -> scope_mask` (8,192 entries), `interpreter_map[(dev, ino)] -> flags` (256 entries), `BPF_MAP_TYPE_INODE_STORAGE` for origin taint & localized Downloads/Documents roots. |
| **Scanner & Vault Architecture** | Per-user Python `monitor.py` + per-user `ClamAV` + per-user `response.py` warm verifier (~2 GiB headroom each). | **Single Shared System `hearth-gated` + `hearth-probe` Pool + Optional Shared `hearth-clamd`** (total RSS **≤ 180 MiB** for 64 accounts), receiving read-only kernel FDs via `SCM_RIGHTS` (zero ambient cross-user filesystem read privileges) + headless `hearth-vaultd` storing per-UID isolated vaults (`0700 <uid>:<uid>`). |

### 4.2 Self-Protection Continuity Across Boot, Crashes, Upgrades & Root-Level APTs

```mermaid
stateDiagram-v2
    [*] --> EarlyBoot: "initramfs / hearth-early-net.service (Before=network-pre.target)"
    EarlyBoot --> AnchorArmed: "hearth-anchor pins BPF LSM links + baseline nftables"
    AnchorArmed --> ActiveProtected: "hearthd starts + BPF_LINK_UPDATE atomic handover (Before=systemd-user-sessions.service)"
    ActiveProtected --> ActiveProtected: "Signed Upgrade / Config Reload via BPF_LINK_UPDATE (0 ms gap)"
    ActiveProtected --> CrashRestart: "hearthd crash (SIGKILL/OOM)"
    CrashRestart --> ActiveProtected: "systemd restarts hearthd; hearth-anchor retains BPF links (0 ms gap)"
    CrashRestart --> DegradedSafe: "StartLimitBurst=3 exhausted -> hearth-recovery.service"
    DegradedSafe --> ActiveProtected: "hearth-anchor keeps LKG BPF LSM + hearth-recovery restores LKG nftables + operator/auto repair"
    ActiveProtected --> SafeModeBoot: "Physical/Bootloader hearth.safemode=1"
    SafeModeBoot --> ActiveProtected: "Console repair + signed re-arm"
```

1. **Closing the Early-Boot Gap**:
   - Update [hearthd.service](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/system/hearthd.service) with `DefaultDependencies=no`, `After=local-fs.target systemd-sysusers.service`, `Before=network-pre.target systemd-user-sessions.service display-manager.service`, and `Wants=network-pre.target`.
   - Split minimal early firewall + BPF anchor loading into `hearth-anchor.service` (`TimeoutStartSec=10s`, <50 ms load time) so boot delay is negligible even on low-power laptops.
2. **Dual-Holder BPF Link Anchor (`hearth-anchor.service`) — Surviving Terminal Failure**:
   - Currently, `FileDescriptorStoreMax=512` releases all BPF links when `hearthd` hits `StartLimitBurst=3` ([DEFENSE-AUDIT.md:L63, L169](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/DEFENSE-AUDIT.md#L63)), and `hearth-recovery.service` restores only nftables.
   - **Fix**: `hearth-anchor` (an ultra-minimal, <200 LoC static Rust/C binary with `MemoryMax=16M`, zero network sockets, zero content parsers) creates and owns the persistent `BPF_LINK`s (via `BPF_LINK_CREATE` + private `bpffs` pin protected by `self.bpf.c`).
   - `hearthd` updates active BPF programs atomically via `BPF_LINK_UPDATE` without ever detaching a hook. If `hearthd` crashes repeatedly and exhausts `StartLimitBurst`, **`hearth-anchor` keeps last-known-good BPF LSM file/exec/self-defense hooks attached indefinitely**, while `hearth-recovery.service` verifies both nftables and `hearth-anchor` generation health!
3. **Closing the `uid == 0` Bypass, Rogue-BPF Load & Surviving Write-FD Gaps in `self.bpf.c`**:
   - **Transition-Lease-Gated Root Defense**: Remove the unconditional `(__u32)bpf_get_current_uid_gid() != 0` bypass in [self.bpf.c:L22](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/self.bpf.c#L22). In guarded mode, **only** PID 1 (for bounded systemd restart/watchdog) and the verified `(tgid, start_boottime)` of `hearthd`/`hearth-anchor` may modify `protected_bpf_objs`, write `protected_disk`, or signal `hearthd`—even `uid == 0` processes are denied (`EPERM`) unless:
     - a cryptographically signed, boot-bound `hearth-trust` transition lease is active (`cfg->mode == 2 && bpf_ktime_get_boot_ns() < cfg->until`), **OR**
     - the system booted via physical/bootloader `hearth.safemode=1`.
   - **Denying Rogue Kernel/BPF Implants**: Upgrade [self.bpf.c:L37–L49](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/self.bpf.c#L37-L49) so that in guarded mode, `BPF_PROG_LOAD` for `BPF_PROG_TYPE_LSM`, `KPROBE`, `RAW_TRACEPOINT_WRITABLE`, and `TRACING` from non-daemon processes is **synchronously denied (`-EPERM`)** unless covered by an explicit signed developer/maintenance lease (and audited in the private ledger).
   - **Closing Existing Write-FD / Writable-VMA Survival**: At arming and immediately after any maintenance transition window closes, `hearthd` runs a kernel `bpf_iter/task_file` sweep checking every open `struct file` and writable VMA across all tasks against `protected_disk` inodes. Any pre-existing write FD held by a non-daemon process triggers an immediate `protect.stale_write_handle` Major Alarm and blocks transition completion until closed.
4. **Priority-Separated Alert Delivery (Resolving the P1 Missing-Alert Bug)**:
   - Replace `Desktop.rows` (single 32-entry FIFO at [service.rs:L462–L478](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bins/hearthd/src/service.rs#L462-L478)) with:
     - `critical_rows: VecDeque<CriticalEvent>` (capacity 256) for `T2/T3/T4` actions, `fw.uncategorized`, `protect.*`, and `coverage.*`—with **explicit monotonic client cursor acknowledgement** (`ack_serial` sent over `alerts-v2` so rows are never evicted before delivery, and persisted into SQLite if disconnected).
     - `advisory_rows: VecDeque<AdvisoryEvent>` (capacity 128) for `T0` advisories with explicit `evicted_advisory_count`.
   - Extend [delivery.rs](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bins/hearthd/src/delivery.rs) to assert `socket_denied + packet_denied == published + grouped + ring_drops` across every test cycle, surfacing `coverage.alert_delivery_gap` immediately on any mismatch.

### 4.3 Offline Trust, Signing, Anti-Rollback & Distro-Agnostic Packaging

1. **Native Rust TUF-Style 2-of-3 Offline Key Hierarchy**:
   - Migrate [generation.py](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/generation.py) signature verification from shelling out to `/usr/bin/openssl` into native Rust `hearth-trust` (`ed25519-dalek` strict mode).
   - Provision three offline key roles in `/etc/hearthav-trust/root.json`:
     - **Root Quorum (2-of-3 offline hardware keys)**: signs key rotations and revocations.
     - **Release Signing Keys (rotatable, ≤ 90-day online / ≤ 180-day air-gapped offline window)**: sign versioned bundles (`hearthd`, embedded BPF, `hearth-probe`, YARA-X/IOC feeds, distro baseline grants, recovery image).
     - **Emergency Rollback Key (separate from Release)**: signs single-use, epoch-bound rollback permits (`hearth-rollback-v1`).
2. **TPM 2.0 + Monotonic Ledger Anti-Rollback**:
   - Store the `(high_serial, epoch)` anti-rollback tuple in a TPM 2.0 NV monotonic index (`TPM2_NV_Increment` / signed policy NV) when a TPM 2.0 device is present, with automatic fallback to root-pinned, ledger-chained checkpoints on non-TPM hardware.
   - Use `CLOCK_BOOTTIME` for all lease/timeout/TTL calculations (matching `hearth-netlink` and `hearth-trust`) and allow configurable air-gapped grace policies so offline Linux hosts never self-destruct due to dead CMOS batteries.
3. **Distro-Agnostic Automatic Package Provenance (`hearth-pkg`)**:
   - Replace the Debian-only `dpkg-query` call in [managed.py:L158](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/managed.py#L158) with a unified Rust `hearth-pkg` adapter supporting:
     - `dpkg` (`/var/lib/dpkg/status` + `.md5sums`/SHA-256 + `DPkg::Post-Invoke` hook)
     - `rpm` (librpm/rpmdb + RPM filetrigger hook)
     - `pacman` (`/var/lib/pacman/local` + `alpm` post-transaction hook)
     - `ostree` / `composefs` / `fs-verity` (immutable Linux distros such as Fedora Silverblue, Bazzite, SteamOS, NixOS)
   - Routine OS updates atomically refresh `pkg_allow_inodes` and `grant_map` in `< 1 s` without requiring manual administrator re-signing, while rejecting any binary whose on-disk digest does not match the signed distribution database!

### 4.4 Zero-SOC Incident Containment & Plain-Language Recovery

For households, developers, and independent Linux users with **no SOC**, containment and recovery must be **automatic, self-contained, accessible (keyboard + screen reader), and terminal-free**:

1. **Autonomous Blast-Radius Playbook (Milliseconds, Zero User Prompts Required)**:
   - On any **T4** runtime detection: (1) freeze process cgroup (`cgroup.freeze=1`), (2) sever live sockets (`sock_kill.bpf.c`), (3) vault offending executable/script (`hearth-vaultd`), (4) if `Documents` write-burst occurred, trigger an instant read-only CoW snapshot (Btrfs/ZFS/LVM thin) or lock `DOCUMENTS` write grants to protect untouched files, and (5) generate an offline, Ed25519-signed, secret-redacted forensic bundle (`/var/lib/hearthd/incidents/<id>.tar.zst`) recording **exactly what was blocked vs. what completed before containment** ([DEFENSE-AUDIT.md:L87](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/DEFENSE-AUDIT.md#L87)).
2. **Three-Action Human Recovery Interface (GUI + Accessible TTY)**:
   - Never expose raw PIDs, BPF map IDs, or hex hashes as the primary decision prompt. Present three clear, screen-reader-accessible actions:
     - **Keep Blocked & Clean Up** *(default)*: terminates the frozen cgroup, retains the reversible vault copy for 30 days, and—if credential/browser scopes were touched before containment—displays a plain-language checklist to revoke sessions and rotate credentials from a clean device.
     - **Restore Mistaken Block** *(1-click undo)*: atomically restores the vaulted file with SHA-256 re-verification, logs user override, and feeds the 2-strike self-healing circuit breaker.
     - **Repair Protection** *(on degraded/recovery state)*: invokes `hearth-recovery` to verify/restore last-known-good signed generation without dropping into an unguarded permissive session.

---

## Part 5: Falsifiable Scientific Hypotheses (`H16..H18`)

To ensure every architectural claim above is empirically validated (or falsified and refined) during Red-Team vs. Blue-Team R&D rounds, we establish three quantitative hypotheses:

### H16 — Sub-5ms Synchronous Pre-Exec Gate Eliminates the Scan-After-Exec Race Without System Lockout
- **Hypothesis**: Replacing asynchronous post-write `inotify` scanning with a two-stage synchronous pre-exec gate (eBPF LSM `exec_verdict_cache` + `BPF_MAP_TYPE_INODE_STORAGE` origin taint + scoped `fanotify` `FAN_OPEN_EXEC_PERM`/interpreter `FAN_OPEN_PERM` broker feeding a pre-warmed Rust `HearthProbe` pool with 5 ms soft / 50 ms hard deadlines) intercepts **100%** of first-use adversarial executions (native ELF, `memfd_create`, and Python/Bash/Node interpreter scripts) *before* the first user instruction executes, while adding `<= 10 µs` p99 overhead to verified distro binaries, `<= 5.0 ms` p99 latency to untrusted files ≤ 16 MiB, and `0` OS/login deadlocks under injected worker stalls or crashes.
- **Test Method**: Execute a QEMU/KVM Linux 6.12+ benchmark harness running: (1) 1,000 benign synthetic race-condition probes (compiled ELFs + Bash/Python/Node scripts from Downloads, Desktop, `/tmp`, and renamed subtrees that immediately write a canary byte on instruction 1), (2) 10,000 cached distro binary invocations (`/usr/bin/true`, `ls`, `git`, `python3`), and (3) 100 chaos-injected `SIGSTOP`/`SIGKILL` stalls on `hearth-gated` while continuously verifying TTY/SSH/desktop login responsiveness and fail-closed Downloads blocking via retained BPF LSM.
- **Target Metric**: `100%` pre-exec interception (`0` canary writes before verdict); verified distro binary p99 overhead `<= 10 µs`; untrusted ≤ 16 MiB p99 probe latency `<= 5.0 ms`; `0` OS/login deadlocks across 100 injected stall/crash cycles.

### H17 — Confidence-Tiered Autonomous Response Bounds False Lockouts Below 1/1,000 Device-Days While Retaining >=99% APT Containment
- **Hypothesis**: Separating deterministic invariants, split-conformal-calibrated Rust `HearthProbe` scores, and telemetry-gated `hearth-fusion` behavioral scores into the 5-tier autonomous response matrix (T0–T4) guarded by the structural system-exclusion set $\mathcal{E}_{\text{sys}}$ and a 2-strike per-rule self-healing circuit breaker reduces benign-overlap false containment from the 5,120 advisory/replay baseline to a Clopper-Pearson 95% one-sided upper confidence bound `< 1.0` mistaken T3/T4 containment per 1,000 device-days (and `0` system lockouts), while autonomously containing `>= 99.0%` of synthetic multi-stage APT chains (credential theft, ransomware burst, memfd/interpreter drop, C2 beacon) with `100%` reversible vault restoration.
- **Test Method**: Evaluate the tiered decision engine across: (1) a held-out real-world benign Linux distribution corpus (`>= 50,000` binaries, stdlib scripts including `ftplib.py`, developer build workloads, and `10,000` simulated device-days of benign-overlap `core_replay.py` streams), (2) `>= 200` benign synthetic multi-stage APT scenarios spanning all 7 `hearth-fusion` rules and 18+ static/morphological threat families, and (3) injected faulty-signature storm tests verifying automatic rule demotion to T2/T0 within `<= 2` user reversals.
- **Target Metric**: `0` lockouts of $\mathcal{E}_{\text{sys}}$ processes; Clopper-Pearson 95% UCB `< 1.0` mistaken T3/T4 containment per 1,000 device-days (`<= 4` events per 10,000 device-days); `>= 99.0%` autonomous containment of synthetic APT chains; `100%` reversible vault restoration; circuit breaker trips in `<= 2` user reversals.

### H18 — Dual-Holder Anchor & Unified Multi-Account Architecture Guarantees Zero-Gap Continuity Across 64 Accounts, Crashes, Upgrades, and Root-Level Tamper Attempts
- **Hypothesis**: Consolidating per-user scanners into one shared multi-account daemon backed by scalable BPF hash maps (`grant_map`/`interpreter_map`), early-boot ordering (`Before=network-pre.target systemd-user-sessions.service`), a minimal `hearth-anchor` BPF-link holder with `BPF_LINK_UPDATE` atomic handover, transition-lease-gated root tamper defense in `self.bpf.c`, and cursor-acknowledged priority alert rings achieves `0` unprotected enforcement gaps across 100 crash/terminal-failure/upgrade cycles for all 64 enrolled UIDs, `0` lost critical denial alerts, `100%` denial of unleased `uid=0` tamper/rogue-BPF attempts, `100%` offline safe-mode recovery, and `<= 200 MiB` total multi-account RSS within the `<= 1.7%` whole-system CPU budget.
- **Test Method**: Run a 100-cycle automated QEMU guest stress suite enrolling 64 UIDs (including localized non-English XDG folders and simulated `dpkg`/`rpm` package upgrades) while continuously probing permitted/denied file operations and TCP/UDP flows across: (1) `SIGKILL` daemon crashes, (2) `StartLimitBurst=3` terminal failures triggering `hearth-recovery`, (3) live signed upgrades and emergency rollbacks, (4) unleased `uid=0` tamper attempts (killing `hearthd`, writing `/etc/hearthd/*`, loading rogue kprobe/LSM BPF), and (5) `hearth.safemode=1` recovery boots. Audit `delivery` counters (`evicted_unsent == 0`) and peak resident memory/CPU.
- **Target Metric**: `0` unauthorized operations or protection gaps across 100 cycles × 64 UIDs; `0` evicted/missing critical denial alerts (`evicted_unsent == 0`); `100%` denial of unleased `uid=0` tamper and rogue-BPF loads; `100%` offline safe-mode recovery; total multi-account RSS `<= 200 MiB` and steady-state whole-system CPU `<= 1.7%`.

---

## Part 6: Phased Implementation Roadmap

| Phase | Deliverables | Exit Gate |
| :--- | :--- | :--- |
| **Phase 1: Synchronous Pre-Exec & Native Probe** | Upgrade `hearth-scan-worker` into multi-worker structured `HearthProbe` (Tier A+B); implement `exec_verdict_cache` + `BPF_MAP_TYPE_INODE_STORAGE` origin taint in `gate.bpf.c`; deploy scoped `hearth-gated` with 5 ms/50 ms deadlines and interpreter open coverage. | **H16 verified** in QEMU harness. |
| **Phase 2: Tiered Autonomy & Guided-Strict Firewall** | Implement T0–T4 autonomous policy engine in `hearthd` + headless `hearth-vaultd`; fix `response.py` pause-then-resume defect; implement $\mathcal{E}_{\text{sys}}$ exclusion, split-conformal calibration, 2-strike circuit breaker, `GuidedStrict` egress profile, dynamic set sizing, and `scoped_recovery` in `compile.rs`. | **H17 verified** on ≥50k benign corpus + ≥200 synthetic APT chains. |
| **Phase 3: Multi-Account, Anchor Continuity & Offline Trust** | Deploy `hearth-anchor.service` (`BPF_LINK_UPDATE`), early-boot ordering, lease-gated `uid=0` + rogue-BPF denial in `self.bpf.c`, `bpf_iter/task_file` write-FD audit, cursor-acked priority alert rings (`delivery.rs`), Rust `hearth-trust` 2-of-3 offline signing + TPM anti-rollback, `hearth-pkg` (`dpkg`/`rpm`/`pacman`/`ostree`), and 3-action accessible recovery UI. | **H18 verified** across 100-cycle 64-UID guest stress test + ≥95% unaided accessibility recovery trial. |
| **Phase 4: Staged Field Rollout** | Voluntary 30-day pilot (1% → 5% → 25% → 100%, ≥10,000 device-days) with automated promotion/stop gates per [DEFENSE-AUDIT.md:L253–L257](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/DEFENSE-AUDIT.md#L253-L257). | Zero lockouts, $\lambda_{\text{UCB}} < 10^{-3}$/device-day, signed release promoted to distro default. |
