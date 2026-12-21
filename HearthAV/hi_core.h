#ifndef HI_CORE_H
#define HI_CORE_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HI_ABI_VERSION          1u
#define HI_MAX_PATH             4096u
#define HI_SHA256_BYTES         32u
#define HI_SHA256_HEX_LEN       65u        /* 64 lowercase hex chars + NUL */
#define HI_MAX_PIDS             4096u
#define HI_MAX_FILE_BYTES       (256ULL * 1024ULL * 1024ULL) /* 256 MiB */
#define HI_COPY_CHUNK_BYTES     (64u * 1024u)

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

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(hi_file_id_t) == 72, "hi_file_id_t ABI");
_Static_assert(sizeof(hi_copy_result_t) == 160, "hi_copy_result_t ABI");
_Static_assert(sizeof(hi_kill_result_t) == 24, "hi_kill_result_t ABI");
#endif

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

/* 1. ABI introspection */
uint32_t hi_abi_version(void);
const char *hi_err_str(int32_t code);

/* 2. Symlink-safe path resolution & identity */
int32_t hi_open_nosymlink(int32_t root_fd, const char *rel_or_abs_path,
                          int32_t flags, uint32_t mode);
int32_t hi_stat_nosymlink(int32_t root_fd, const char *path, hi_file_id_t *out_id);

/* 3. Pure C11 SHA-256 hashing */
int32_t hi_sha256_fd(int32_t fd, uint64_t max_bytes,
                     char out_hex[HI_SHA256_HEX_LEN], uint64_t *out_bytes);
int32_t hi_sha256_path(int32_t root_fd, const char *path, uint64_t max_bytes,
                       char out_hex[HI_SHA256_HEX_LEN], hi_file_id_t *out_id);

/* 4. Dual-backend safe copy (FICLONE / copy_file_range / bounded read-write) */
int32_t hi_copy_file_safe(int32_t src_root_fd, const char *src_path,
                          int32_t dst_root_fd, const char *dst_path,
                          uint32_t dst_mode, uint64_t max_bytes,
                          uint32_t flags, hi_copy_result_t *out_res);

/* 5. Symlink-safe atomic file replacement */
int32_t hi_atomic_replace_file(int32_t root_fd, const char *target_path,
                               const uint8_t *data, size_t len,
                               uint32_t mode, uint32_t flags,
                               const hi_file_id_t *expected_id,
                               char out_sha256[HI_SHA256_HEX_LEN]);

/* 6. Safe unlink & chmod without following symlinks */
int32_t hi_unlink_nosymlink(int32_t root_fd, const char *target_path,
                            int32_t allow_symlink, const hi_file_id_t *expected_id);
int32_t hi_chmod_nosymlink(int32_t root_fd, const char *target_path, uint32_t mode);

/* 7. Immutable & append-only flag management (chattr +i / +a defense) */
int32_t hi_get_file_flags(int32_t root_fd, const char *path, uint32_t *out_flags);
int32_t hi_clear_immutable(int32_t root_fd, const char *path, uint32_t *out_prev_flags);

/* 8. Immutable E_sys protection check */
int32_t hi_is_esys_pid(pid_t pid, const char *proc_root);

/* 9. Race-free pidfd signal delivery */
int32_t hi_pidfd_signal(pid_t pid, int32_t sig, uint64_t expected_starttime_ticks,
                        const char *proc_root);

/* 10. Anti-respawn process-tree freeze / kill */
int32_t hi_kill_group_antirespawn(const pid_t *seed_pids, size_t seed_count,
                                  uint32_t flags, uint32_t max_rounds,
                                  const char *proc_root, hi_kill_result_t *out_res);

/* 11. Cgroup v2 native control helpers */
int32_t hi_cgroup_is_protected(const char *cgroup_dir);
int32_t hi_cgroup_throttle(const char *cgroup_dir, uint64_t cpu_quota_us, uint64_t cpu_period_us);
int32_t hi_cgroup_freeze(const char *cgroup_dir, int32_t freeze_flag);
int32_t hi_cgroup_kill(const char *cgroup_dir);
int32_t hi_cgroup_populated(const char *cgroup_dir, int32_t *out_populated);
int32_t hi_cgroup_is_empty(const char *cgroup_dir);

#ifdef __cplusplus
}
#endif

#endif /* HI_CORE_H */
