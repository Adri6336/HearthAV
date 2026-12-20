# HearthImmune — C11 & Python ABI Contract

**Document ID:** `HI-ABI-001`  
**Program:** HearthAV Research Program 5 — HearthImmune  
**Branch:** `immune/charter-arch`  
**Status:** Round 0 Binding Interface Specification (Blue Team / Red Team / Verification Lab)  
**Date:** December 20, 2026  

---

## 1. Source Layout & Build Contract

All Round 1–3 implementation artifacts reside under `research_immune/src/`:

```text
research_immune/src/
├── Makefile                    # Builds libhi_core.so (release + asan/ubsan targets)
├── hi_core.h                   # Public C11 ABI header (HI_ABI_VERSION == 1)
├── hi_core.c                   # Hardened C11 native helper implementation
├── libhi_core.so               # Compiled shared library (loaded via ctypes)
├── hi_bindings.py              # Strict ctypes wrapper + HIError hierarchy
├── hearth_immune_reflex.py     # EsysGuard + HomeostaticReflex (M1/M2/M3)
├── hearth_immune_shadow.py     # Dual-Backend CoW / Ext4 ShadowJournal
├── hearth_immune_persist.py    # 16-Vector PersistenceHealer (hunk diff-reverter)
├── hearth_immune_verify.py     # PostHealVerifier (cross-view + L3 escalator)
└── hearth_immune.py            # ImmuneEngine, AutonomyCircuitBreaker, AuditLedger, UndoManager
```

### 1.1 C11 Compilation & Hardening Flags

- **Production shared library (`libhi_core.so`):**
  ```makefile
  CFLAGS = -std=c11 -D_GNU_SOURCE -O2 -fPIC -Wall -Wextra -Werror \
           -Wformat=2 -Wshadow -Wconversion -Wno-sign-conversion \
           -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fno-strict-aliasing
  LDFLAGS = -shared -Wl,-z,relro,-z,now -Wl,-z,noexecstack
  ```
- **Sanitizer verification target (`libhi_core_asan.so` + fuzz harness):**
  ```makefile
  ASAN_FLAGS = -std=c11 -D_GNU_SOURCE -O1 -g -fPIC -Wall -Wextra -Werror \
               -fsanitize=address,undefined -fno-omit-frame-pointer
  ```
- **External library dependencies:** **ZERO** (glibc + Linux kernel headers only; SHA-256 implemented natively in pure C11 inside `hi_core.c`).
- **Python runtime requirements:** Python `3.10+` **standard library only** (`ctypes`, `dataclasses`, `difflib`, `enum`, `errno`, `fcntl`, `hashlib`, `json`, `os`, `pathlib`, `re`, `secrets`, `signal`, `sqlite3`, `stat`, `subprocess`, `threading`, `time`).

---

## 2. C11 Native Library (`libhi_core.so`) ABI Specification

### 2.1 Constants & Buffer Bounds (`hi_core.h`)

```c
#ifndef HI_CORE_H
#define HI_CORE_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define HI_ABI_VERSION          1u
#define HI_MAX_PATH             4096u
#define HI_SHA256_BYTES         32u
#define HI_SHA256_HEX_LEN       65u        /* 64 lowercase hex chars + NUL */
#define HI_MAX_PIDS             4096u
#define HI_MAX_FILE_BYTES       (256ULL * 1024ULL * 1024ULL) /* 256 MiB */
#define HI_COPY_CHUNK_BYTES     (64u * 1024u)
```

### 2.2 Canonical Error Codes (`hi_err_t`)

All exported functions returning `int32_t` return `HI_OK` (`0`) on success or a negative `hi_err_t` on failure. Functions never invoke `exit()`, `abort()`, `system()`, or `popen()`.

```c
typedef enum {
    HI_OK                 =   0,  /* Success */
    HI_ERR_EINVAL         =  -1,  /* Null pointer, bad length, invalid flag/path */
    HI_ERR_ESYS_PROTECTED =  -2,  /* Target PID or cgroup belongs to immutable E_sys */
    HI_ERR_SYMLINK        =  -3,  /* Symlink encountered (ELOOP / EXDEV / RESOLVE_NO_SYMLINKS) */
    HI_ERR_TOCTOU         =  -4,  /* Identity (dev/ino/size/ctime/nlink) mutated mid-operation */
    HI_ERR_NOENT          =  -5,  /* Target path, PID, or cgroup does not exist */
    HI_ERR_PERM           =  -6,  /* EACCES / EPERM (e.g., immutable flag or unprivileged op) */
    HI_ERR_IO             =  -7,  /* Read/write/fsync/rename I/O error */
    HI_ERR_QUOTA          =  -8,  /* File exceeds max_bytes or ENOSPC/EDQUOT */
    HI_ERR_NOMEM          =  -9,  /* Memory allocation failure */
    HI_ERR_NOSUPP         = -10,  /* Kernel primitive unsupported (e.g., FICLONE on ext4) */
    HI_ERR_CORRUPT        = -11,  /* Checksum mismatch or invalid file type (non-regular) */
    HI_ERR_EXISTS         = -12,  /* Exclusive creation collision (EEXIST) */
    HI_ERR_BUSY           = -13,  /* Target still populated or resource busy */
    HI_ERR_BOUNDARY       = -14,  /* Path traversal ('..') or confinement root escape */
} hi_err_t;
```

### 2.3 Exported Data Structures

```c
/* Exact inode/identity stamp (aligned with HearthAV scanner.stamp) */
typedef struct {
    uint64_t dev;
    uint64_t ino;
    uint64_t size;
    int64_t  ctime_sec;
    int64_t  ctime_nsec;
    int64_t  mtime_sec;
    int64_t  mtime_nsec;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    uint32_t nlink;
} hi_file_id_t;

/* Result of hi_copy_file_safe */
typedef struct {
    uint64_t bytes_copied;
    uint32_t backend_used;   /* 1 = FICLONE (CoW), 2 = copy_file_range, 3 = read/write */
    uint32_t reserved;
    char     sha256_hex[HI_SHA256_HEX_LEN];
    hi_file_id_t src_id;
} hi_copy_result_t;

/* Result of hi_kill_group_antirespawn */
typedef struct {
    uint32_t stopped_count;
    uint32_t killed_count;
    uint32_t skipped_esys_count;
    uint32_t survivor_count;
    uint32_t rounds_used;
    uint32_t reserved;
} hi_kill_result_t;

/* Copy backend flags */
#define HI_COPY_PREFER_FICLONE   0x01u
#define HI_COPY_REQUIRE_FICLONE  0x02u
#define HI_COPY_FSYNC            0x04u
#define HI_COPY_REJECT_HARDLINK  0x08u

/* Atomic replace flags */
#define HI_REPLACE_REJECT_HARDLINK 0x01u
#define HI_REPLACE_CHECK_STAMP     0x02u
#define HI_REPLACE_FSYNC_DIR       0x04u

/* Kill group flags */
#define HI_KILL_STOP_ONLY          0x01u  /* Freeze all descendants via SIGSTOP, do not SIGKILL */
```

### 2.4 Exported C11 Symbol Signatures

Every function MUST validate all pointer arguments (`!= NULL`), enforce `HI_MAX_PATH` / `HI_MAX_PIDS` / `HI_MAX_FILE_BYTES` bounds, close all owned file descriptors on every error path, and execute with zero global mutable state (thread-safe).

```c
/* 1. ABI introspection */
uint32_t hi_abi_version(void);
const char *hi_err_str(int32_t code);

/* 2. Symlink-safe path resolution & identity */
/* Uses SYS_openat2(RESOLVE_NO_SYMLINKS [| RESOLVE_BENEATH if root_fd >= 0]),
 * with component-wise openat(..., O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC) fallback on ENOSYS.
 * Rejects any symlink component, '..' escape, or path length >= HI_MAX_PATH.
 * Returns >= 0 open fd on success, or negative hi_err_t on error. */
int32_t hi_open_nosymlink(int32_t root_fd, const char *rel_or_abs_path,
                          int32_t flags, uint32_t mode);

/* Safe lstat without following any intermediate or final symlink.
 * If root_fd >= 0, enforces confinement beneath root_fd (no '..' or symlink escape). */
int32_t hi_stat_nosymlink(int32_t root_fd, const char *path, hi_file_id_t *out_id);

/* 3. Pure C11 SHA-256 hashing */
/* Computes SHA-256 of pinned regular fd from offset 0 up to max_bytes.
 * Verifies fstat(fd) identity is unchanged before and after hashing (else HI_ERR_TOCTOU). */
int32_t hi_sha256_fd(int32_t fd, uint64_t max_bytes,
                     char out_hex[HI_SHA256_HEX_LEN], uint64_t *out_bytes);

/* Opens path via hi_open_nosymlink(O_RDONLY | O_CLOEXEC), enforces S_ISREG, hashes it. */
int32_t hi_sha256_path(int32_t root_fd, const char *path, uint64_t max_bytes,
                       char out_hex[HI_SHA256_HEX_LEN], hi_file_id_t *out_id);

/* 4. Dual-backend safe copy (FICLONE / copy_file_range / bounded read-write) */
/* Copies src_path (under src_root_fd if >= 0) to newly created dst_path (O_CREAT|O_EXCL|O_NOFOLLOW)
 * with dst_mode (e.g. 0600 or 0400). Rejects symlinks, special files, and optionally hardlinks.
 * Computes streaming SHA-256, verifies src identity post-copy, fsyncs dst + parent dir. */
int32_t hi_copy_file_safe(int32_t src_root_fd, const char *src_path,
                          int32_t dst_root_fd, const char *dst_path,
                          uint32_t dst_mode, uint64_t max_bytes,
                          uint32_t flags, hi_copy_result_t *out_res);

/* 5. Symlink-safe atomic file replacement */
/* Writes `data` (`len` bytes) into a private sibling temp file (O_CREAT|O_EXCL|O_NOFOLLOW)
 * inside pinned parent dirfd, fchmod(mode), fsync(tmp_fd), verifies existing target (if any)
 * is not a symlink (and matches expected_id if HI_REPLACE_CHECK_STAMP set, and nlink<=1 if
 * HI_REPLACE_REJECT_HARDLINK set), atomically renameat()s onto target, and fsyncs parent dir.
 * On any failure, unlinks temp file and leaves target untouched. */
int32_t hi_atomic_replace_file(int32_t root_fd, const char *target_path,
                               const uint8_t *data, size_t len,
                               uint32_t mode, uint32_t flags,
                               const hi_file_id_t *expected_id,
                               char out_sha256[HI_SHA256_HEX_LEN]);

/* 6. Safe unlink without following symlinks */
/* Verifies parent path without symlinks, rejects symlink target unless allow_symlink!=0,
 * optionally checks expected_id (dev/ino), unlinks and fsyncs parent dir. */
int32_t hi_unlink_nosymlink(int32_t root_fd, const char *target_path,
                            int32_t allow_symlink, const hi_file_id_t *expected_id);

/* 7. Immutable & append-only flag management (chattr +i / +a defense) */
/* Reads FS_IOC_GETFLAGS on pinned non-symlink path. */
int32_t hi_get_file_flags(int32_t root_fd, const char *path, uint32_t *out_flags);

/* Clears FS_IMMUTABLE_FL | FS_APPEND_FL via FS_IOC_SETFLAGS on pinned non-symlink path.
 * Returns HI_OK if cleared or already clear; HI_ERR_PERM if EPERM/EACCES; HI_ERR_NOSUPP if fs unsupported. */
int32_t hi_clear_immutable(int32_t root_fd, const char *path, uint32_t *out_prev_flags);

/* 8. Immutable E_sys protection check */
/* Returns 1 if pid is in E_sys, 0 if NOT in E_sys, or negative hi_err_t on invalid pid/error.
 * Checks: pid<=2, self/ppid/ancestor chain, kthread check, root-owned canonical /proc/<pid>/exe,
 * and protected cgroup slices. Never trusts /proc/<pid>/comm alone. */
int32_t hi_is_esys_pid(pid_t pid, const char *proc_root);

/* 9. Race-free pidfd signal delivery */
/* Pins pid via SYS_pidfd_open(pid, 0), enforces hi_is_esys_pid()==0 (else HI_ERR_ESYS_PROTECTED),
 * optionally verifies /proc/<pid>/stat starttime == expected_starttime_ticks (if != 0),
 * and delivers sig via SYS_pidfd_send_signal. */
int32_t hi_pidfd_signal(pid_t pid, int32_t sig, uint64_t expected_starttime_ticks,
                        const char *proc_root);

/* 10. Anti-respawn process-tree freeze / kill */
/* Discovers all descendants of seed_pids[0..seed_count-1] under proc_root, filters out E_sys,
 * pins pidfds, iteratively sends SIGSTOP until 2 consecutive scans find 0 unstopped descendants
 * (max max_rounds, default 64). Unless HI_KILL_STOP_ONLY is set, sends SIGKILL to all pinned
 * pidfds in batch and verifies 0 live non-E_sys descendants remain. */
int32_t hi_kill_group_antirespawn(const pid_t *seed_pids, size_t seed_count,
                                  uint32_t flags, uint32_t max_rounds,
                                  const char *proc_root, hi_kill_result_t *out_res);

/* 11. Cgroup v2 native control helpers */
/* Rejects protected E_sys slices (init.scope, system.slice/systemd-*, dbus*, hearth*, display-manager*). */
int32_t hi_cgroup_is_protected(const char *cgroup_dir);
int32_t hi_cgroup_throttle(const char *cgroup_dir, uint64_t cpu_quota_us, uint64_t cpu_period_us);
int32_t hi_cgroup_freeze(const char *cgroup_dir, int32_t freeze_flag); /* 1=freeze, 0=thaw */
int32_t hi_cgroup_kill(const char *cgroup_dir);                        /* writes "1" to cgroup.kill */
int32_t hi_cgroup_populated(const char *cgroup_dir, int32_t *out_populated);

#endif /* HI_CORE_H */
```

---

## 3. Python 3.10+ Public API Contract

All classes below are exported from their respective modules under `research_immune/src/`. Constructors MUST accept injectable root directories so tests and the verification lab run strictly inside ephemeral sandboxes with zero host mutation.

### 3.1 Shared Enums & Dataclasses (re-exported by `hearth_immune.py`)

```python
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from pathlib import Path
from typing import Any

class TrustLevel(IntEnum):
    L0 = 0  # Isolated transient process
    L1 = 1  # User-space breach + user files / L1 persistence
    L2 = 2  # Privileged user-space (uid=0) with attested clean kernel
    L3 = 3  # Kernel / eBPF / LKM / initramfs / cross-view breach (NO LIVE HEAL)
    L4 = 4  # Bootloader / UEFI / firmware breach (NO LIVE HEAL)

class ResponseLevel(IntEnum):
    M0 = 0  # Observe / Allow (E_sys pinned here)
    M1 = 1  # Homeostatic Throttle (pH)
    M2 = 2  # Reversible Stasis (cgroup.freeze / pidfd SIGSTOP)
    M3 = 3  # Surgical Eviction (cgroup.kill / anti-respawn kill + vault)
    M4 = 4  # Surgical Tissue Repair (shadow rollback + persistence diff-revert)
    M5 = 5  # Systemic Escalation (Offline Rescue handoff)

class ShadowBackend(str, Enum):
    AUTO = "auto"
    COW_REFLINK = "cow_reflink"
    EXT4_MICRO_JOURNAL = "ext4_micro_journal"

class VerifyVerdict(str, Enum):
    VERIFIED_CLEAN = "verified_clean"
    RESIDUAL_DETECTED = "residual_detected"
    ESCALATE_M5 = "escalate_m5"

class HealStatus(str, Enum):
    ALLOWED_M0 = "allowed_m0"
    THROTTLED_M1 = "throttled_m1"
    FROZEN_M2 = "frozen_m2"
    THAWED_BENIGN = "thawed_benign"
    CIRCUIT_BREAKER_HELD_M2 = "circuit_breaker_held_m2"
    HEALED_VERIFIED = "healed_verified"
    ESCALATED_M5 = "escalated_m5"

class PersistenceVector(str, Enum):
    XDG_AUTOSTART   = "V01_xdg_autostart"
    SYSTEMD_USER    = "V02_systemd_user"
    DBUS_USER       = "V03_dbus_user"
    SHELL_PROFILE   = "V04_shell_profile"
    SSH_AUTH_KEYS   = "V05_ssh_authorized_keys"
    SSH_CONFIG      = "V06_ssh_config"
    PYTHON_PTH      = "V07_python_pth"
    GIT_HOOKS_DEV   = "V08_git_hooks_dev"
    BROWSER_NMH     = "V09_browser_nmh"
    CRON_AT         = "V10_cron_at"
    SYSTEMD_SYSTEM  = "V11_systemd_system"
    LD_PRELOAD      = "V12_ld_preload"
    PAM_NSS         = "V13_pam_nss"
    UDEV_RULES      = "V14_udev_rules"
    PKG_HOOKS       = "V15_pkg_hooks"
    IMMUTABLE_CLOAK = "V16_immutable_cloak"
```

```python
@dataclass(frozen=True)
class ThreatSignal:
    incident_id: str
    lineage_id: str                     # Root lineage identifier (e.g. "pid:1234:start:99812")
    pids: tuple[int, ...]               # Primary + known associated PIDs
    score: float                        # 0.0 .. 1.0 composite threat score
    corroborated: bool                  # True iff >= 2 independent signals OR canary trip
    detector_sources: tuple[str, ...]   # e.g. ("hearth-probe", "hearth-fusion", "canary")
    trust_hint: TrustLevel = TrustLevel.L0
    cgroup_path: Path | None = None
    tainted_paths: tuple[Path, ...] = ()
    associated_lineages: tuple[str, ...] = ()  # Cross-lineage artifact handoff (W2-2)
    canary_tripped: bool = False
    binary_sha256: str | None = None

@dataclass(frozen=True)
class EvidenceSnapshot:
    incident_id: str
    captured_at: float
    pids: tuple[int, ...]
    exe_paths: dict[int, str]
    exe_sha256: dict[int, str]          # Captured while frozen (including memfd/deleted ELFs)
    cmdlines: dict[int, str]
    fileless_pids: tuple[int, ...]      # /memfd: or (deleted)
    io_uring_pids: tuple[int, ...]      # anon_inode:[io_uring] in /proc/<pid>/fd
    captured_elf_vault_paths: dict[int, str]

@dataclass(frozen=True)
class ContainmentRecord:
    incident_id: str
    response_level: ResponseLevel
    backend: str                        # "cgroup_v2" | "pidfd_fallback" | "esys_blocked"
    latency_ms: float
    affected_pids: tuple[int, ...]
    skipped_esys_pids: tuple[int, ...]
    evidence: EvidenceSnapshot | None = None
    cgroup_path: str | None = None

@dataclass(frozen=True)
class RestoreProof:
    proof_id: str                       # 32-char lowercase hex token
    incident_id: str
    created_at: int                     # UNIX epoch seconds
    operation: str                      # "shadow_rollback" | "persist_revert" | "persist_quarantine"
    target_path: str
    pre_heal_sha256: str | None         # SHA-256 of attacker-mutated state (None if file absent)
    restored_sha256: str | None         # SHA-256 of restored clean state (None if removed to vault)
    undo_vault_path: str | None         # 0400 copy of pre-heal state in 0700 vault
    mode: int                           # Original POSIX mode (0o000..0o777)
    binding_sha256: str                 # Canonical SHA-256 binding all proof fields

@dataclass(frozen=True)
class RollbackReport:
    incident_id: str
    backend: ShadowBackend
    restored_files: tuple[str, ...]
    skipped_untainted_files: tuple[str, ...]
    conflict_files: tuple[str, ...]
    failed_files: dict[str, str]
    proofs: tuple[RestoreProof, ...]
    elapsed_ms: float

@dataclass(frozen=True)
class PersistHealReport:
    incident_id: str
    vectors_scanned: int                # Always 16
    removed_rogue_files: tuple[str, ...]
    hunk_reverted_files: tuple[str, ...]
    benign_hunks_preserved: int
    malicious_hunks_removed: int
    immutable_flags_cleared: tuple[str, ...]
    bind_mounts_flagged: tuple[str, ...]
    failed_targets: dict[str, str]
    proofs: tuple[RestoreProof, ...]
    elapsed_ms: float

@dataclass(frozen=True)
class VerifyFinding:
    code: str                           # e.g. "HIDDEN_PID_CROSSVIEW", "UNAUTHORIZED_BPF", "BOOT_TAMPER"
    severity: TrustLevel                # L1/L2 residual vs L3/L4 trust boundary breach
    detail: str
    artifact: str | None = None

@dataclass(frozen=True)
class VerificationReport:
    incident_id: str
    verdict: VerifyVerdict
    effective_trust_level: TrustLevel
    cgroup_empty: bool
    survivor_pids: tuple[int, ...]
    persistence_residuals: tuple[str, ...]
    findings: tuple[VerifyFinding, ...]
    elapsed_ms: float

@dataclass(frozen=True)
class UndoReceipt:
    incident_id: str
    proof_ids: tuple[str, ...]
    restored_count: int
    verified_sha256_matches: int
    failed: dict[str, str]

@dataclass(frozen=True)
class HealIncidentReport:
    incident_id: str
    status: HealStatus
    trust_level: TrustLevel
    final_response: ResponseLevel
    containment: ContainmentRecord | None
    rollback: RollbackReport | None
    persist_heal: PersistHealReport | None
    verification: VerificationReport | None
    proof_ids: tuple[str, ...]
    m5_manifest_path: str | None = None
    total_elapsed_ms: float = 0.0
```

### 3.2 Module Class & Method Signatures

#### `hearth_immune_reflex.py`
```python
class EsysGuard:
    def __init__(self, proc_root: Path = Path("/proc"), extra_protected_pids: set[int] | None = None): ...
    def is_protected_pid(self, pid: int) -> bool: ...
    def is_protected_cgroup(self, cgroup_path: Path) -> bool: ...
    def filter_targets(self, pids: Iterable[int]) -> tuple[list[int], list[int]]:
        """Returns (actionable_pids, skipped_esys_pids)."""

class HomeostaticReflex:
    def __init__(self, vault_dir: Path, proc_root: Path = Path("/proc"),
                 cgroup_root: Path = Path("/sys/fs/cgroup"),
                 esys_guard: EsysGuard | None = None): ...
    def throttle_m1(self, incident_id: str, pids: Sequence[int],
                    cgroup_path: Path | None = None,
                    cpu_quota_us: int = 5000, cpu_period_us: int = 100000) -> ContainmentRecord: ...
    def unthrottle_m1(self, incident_id: str) -> bool: ...
    def freeze_m2(self, incident_id: str, pids: Sequence[int],
                  cgroup_path: Path | None = None,
                  capture_evidence: bool = True) -> ContainmentRecord: ...
    def thaw_m2(self, incident_id: str) -> bool: ...
    def evict_m3(self, incident_id: str, pids: Sequence[int],
                 cgroup_path: Path | None = None,
                 max_rounds: int = 64) -> ContainmentRecord: ...
    def snapshot_evidence(self, incident_id: str, pids: Sequence[int]) -> EvidenceSnapshot: ...
```

#### `hearth_immune_shadow.py`
```python
class ShadowJournal:
    def __init__(self, shadow_dir: Path, vault_dir: Path,
                 protected_roots: Sequence[Path],
                 backend: ShadowBackend = ShadowBackend.AUTO,
                 max_total_bytes: int = 64 * 1024 * 1024,
                 max_lineage_ratio: float = 0.15,
                 max_lineage_files: int = 256,
                 protected_tier_ratio: float = 0.80): ...
    def snapshot_existing_baseline(self, root: Path) -> int:
        """Marks existing files under root as protected-origin before monitoring."""
    def record_pre_write(self, target_path: Path, lineage_id: str,
                         pid: int, is_new_file: bool = False) -> tuple[bool, bool]:
        """Captures clean pre-write shadow copy on first untrusted write.
        Returns (captured, shadow_pressure_triggered)."""
    def record_artifact_handoff(self, source_lineage: str, artifact_path: Path) -> None:
        """Tracks cross-lineage artifact creation (W2-2 defense)."""
    def resolve_tainted_lineages(self, root_lineages: Iterable[str],
                                 writer_reads: dict[str, set[Path]] | None = None) -> set[str]:
        """Computes transitive taint closure across dropped/shared artifacts."""
    def rollback_lineage(self, incident_id: str, tainted_lineages: set[str],
                         ledger: "AuditLedger | None" = None) -> RollbackReport: ...
    def undo_proof(self, proof: RestoreProof, ledger: "AuditLedger | None" = None) -> bool: ...
    def stats(self) -> dict[str, Any]: ...
```

#### `hearth_immune_persist.py`
```python
class PersistenceHealer:
    def __init__(self, home_root: Path, sys_root: Path,
                 baseline_dir: Path, vault_dir: Path,
                 repo_roots: Sequence[Path] = (),
                 mountinfo_path: Path = Path("/proc/self/mountinfo")): ...
    def capture_baseline(self, label: str = "clean",
                         sign_key: bytes | None = None) -> dict[str, Any]:
        """Snapshots all 16 canonical persistence surfaces (< 2 MiB) into a hash-bound manifest."""
    def verify_baseline_integrity(self) -> bool:
        """Detects baseline tampering / poisoning (W2-7)."""
    def record_pre_taint_snapshot(self, target_path: Path) -> bool:
        """Captures pre-taint copy of a persistence file right before a tracked lineage mutates it."""
    def record_benign_edit(self, target_path: Path, added_lines: Sequence[str] | None = None) -> None:
        """Optionally records untainted lineage benign changes for 3-way merge attribution."""
    def scan_diffs(self) -> list[dict[str, Any]]:
        """Scans all 16 canonical vectors against clean baseline + bind-mount cloaks."""
    def heal(self, incident_id: str, tainted_paths: Iterable[Path] | None = None,
             tainted_markers: Iterable[str] | None = None,
             ledger: "AuditLedger | None" = None) -> PersistHealReport:
        """Performs hunk-level surgical diff-reversion preserving 100% of benign edits,
        clears immutable/permission traps safely via libhi_core.so, commits RestoreProofs."""
    def undo_proof(self, proof: RestoreProof, ledger: "AuditLedger | None" = None) -> bool: ...
```

#### `hearth_immune_verify.py`
```python
class PostHealVerifier:
    def __init__(self, proc_root: Path = Path("/proc"),
                 cgroup_root: Path = Path("/sys/fs/cgroup"),
                 boot_root: Path = Path("/boot"),
                 bpf_root: Path = Path("/sys/fs/bpf"),
                 mountinfo_path: Path = Path("/proc/self/mountinfo"),
                 persist_healer: PersistenceHealer | None = None,
                 trusted_manifest: dict[str, str] | None = None,
                 bpf_allowlist: set[str] | None = None,
                 lkm_allowlist: set[str] | None = None): ...
    def capture_clean_attestation(self) -> dict[str, Any]:
        """Records reference /boot hashes, loaded LKM set, BPF set, and package hashes."""
    def verify(self, incident_id: str,
               expected_dead_pids: Sequence[int] = (),
               cgroup_path: Path | None = None,
               observed_scheduler_pids: set[int] | None = None,
               bpf_progs_snapshot: Sequence[dict[str, Any]] | None = None,
               lkm_proc_modules: set[str] | None = None,
               lkm_sys_modules: set[str] | None = None,
               pkg_integrity_results: dict[str, str] | None = None,
               verifier_db_ok: bool = True) -> VerificationReport:
        """Runs all 6 independent verification checks. NEVER emits VERIFIED_CLEAN on any
        survivor, residual persistence diff, or L3/L4 anomaly."""
```

#### `hearth_immune.py`
```python
class AuditLedger:
    """Hash-chained SQLite/JSONL audit ledger compatible with HearthAV/ledger.py semantics."""
    def __init__(self, db_path: Path): ...
    def add(self, action: str, actor: str, **fields: Any) -> str: ...
    def record_proof(self, proof: RestoreProof, actor: str = "immune") -> None: ...
    def get_proof(self, proof_id: str) -> RestoreProof | None: ...
    def verify_chain(self) -> dict[str, Any]: ...
    def close(self) -> None: ...

class AutonomyCircuitBreaker:
    def __init__(self, window_seconds: int = 600, max_fp_strikes: int = 2,
                 max_unrelated_m3: int = 3): ...
    @property
    def is_open(self) -> bool: ...
    def record_m3_execution(self, lineage_id: str, binary_sha256: str | None = None,
                            canary_tripped: bool = False) -> bool: ...
    def record_false_positive_undo(self, lineage_id: str) -> bool: ...
    def reset(self, actor: str = "user") -> None: ...

class ImmuneEngine:
    def __init__(self, state_dir: Path, home_root: Path, sys_root: Path,
                 protected_roots: Sequence[Path],
                 proc_root: Path = Path("/proc"),
                 cgroup_root: Path = Path("/sys/fs/cgroup"),
                 boot_root: Path = Path("/boot"),
                 bpf_root: Path = Path("/sys/fs/bpf"),
                 preferences: dict[str, Any] | None = None,
                 shadow_backend: ShadowBackend = ShadowBackend.AUTO,
                 shadow_quota_bytes: int = 64 * 1024 * 1024): ...
    def authorize_preferences(self, prefs: dict[str, Any] | None) -> bool:
        """Fail-closed validation aligned with HearthAV/preferences.py."""
    def handle_signal(self, signal: ThreatSignal,
                      verify_overrides: dict[str, Any] | None = None) -> HealIncidentReport: ...
    def thaw_incident(self, incident_id: str, mark_false_positive: bool = False) -> bool: ...
    def undo_incident(self, incident_id: str, actor: str = "user") -> UndoReceipt: ...
    def escalate_m5(self, incident_id: str, trust_level: TrustLevel,
                    findings: Sequence[VerifyFinding],
                    evidence: EvidenceSnapshot | None = None) -> Path: ...
    def rollback_behavioral_baseline(self, incident_id: str) -> bool: ...
    def close(self) -> None: ...
```

---

## 4. Canonical JSON Schemas

All JSON objects written to the ledger, vault, or escalation manifests MUST use HearthAV's canonical encoding (`json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)`).

### 4.1 `RestoreProof` Schema (`<vault_dir>/proofs/<proof_id>.json`, mode `0600`)

```json
{
  "schema_version": 1,
  "proof_id": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
  "incident_id": "inc-20261220-0001",
  "created_at": 1797804400,
  "operation": "shadow_rollback",
  "target_path": "/home/user/Documents/report.pdf",
  "pre_heal_sha256": "<64-hex-or-null>",
  "restored_sha256": "<64-hex-or-null>",
  "undo_vault_path": "/var/lib/hearth-immune/vault/a1b2c3d4.../payload",
  "mode": 384,
  "binding_sha256": "<sha256-of-canonical-payload-without-binding_sha256>"
}
```

### 4.2 `AuditLedger` Record Schema (Compatible with `HearthAV/ledger.py`)

```json
{
  "seq": 42,
  "at": 1797804401,
  "action": "immune_healed",
  "actor": "immune",
  "data": {
    "incident_id": "inc-20261220-0001",
    "trust_level": 1,
    "response_level": 4,
    "proof_count": 3,
    "verdict": "verified_clean"
  },
  "previous": "<64-hex-previous-hash>",
  "hash": "<sha256([seq, at, action, actor, canonical_data, previous])>"
}
```

### 4.3 `M5EscalationManifest` Schema (`<state_dir>/m5_escalation.json`, mode `0600`)

```json
{
  "schema_version": 1,
  "incident_id": "inc-20261220-0009",
  "escalated_at": 1797804512,
  "trust_level": "L3",
  "live_heal_prohibited": true,
  "recommended_action": "hearthav_offline_rescue",
  "containment_active": true,
  "findings": [
    {
      "code": "UNAUTHORIZED_BPF",
      "severity": 3,
      "detail": "Unallowlisted kprobe program attached to sys_getdents64",
      "artifact": "/sys/fs/bpf/rogue_hide"
    }
  ],
  "evidence_sha256": "<64-hex-or-null>",
  "manifest_sha256": "<sha256-of-canonical-body>"
}
```
