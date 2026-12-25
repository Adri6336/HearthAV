/* SPDX-License-Identifier: MIT
 *
 * HearthShell Pillar E — Kernel Containment Core Header (H9, RS-11..RS-14)
 *
 * Linux x86-64 & aarch64 Landlock ABI v1..v10 + Default-Deny Seccomp-BPF +
 * W^X (MDWE) + explicit_bzero confinement primitives shared by
 * `hs_sandbox_launcher` and `libhs_confinement.so`.
 */

#ifndef HS_CONFINEMENT_H
#define HS_CONFINEMENT_H

#include <stddef.h>
#include <stdint.h>
#include <sys/syscall.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Portable syscall numbers derived from <sys/syscall.h> with UAPI fallbacks
 * for newer syscalls on older LTS distro headers (x86_64 and aarch64). */
#if defined(SYS_seccomp)
#define HS_NR_seccomp SYS_seccomp
#elif defined(__x86_64__) && !defined(__ILP32__)
#define HS_NR_seccomp 317
#elif defined(__aarch64__)
#define HS_NR_seccomp 277
#endif

#if defined(SYS_close_range)
#define HS_NR_close_range SYS_close_range
#elif defined(__x86_64__) || defined(__aarch64__)
#define HS_NR_close_range 436
#endif

#if defined(SYS_landlock_create_ruleset)
#define HS_NR_landlock_create_ruleset SYS_landlock_create_ruleset
#elif defined(__x86_64__) || defined(__aarch64__)
#define HS_NR_landlock_create_ruleset 444
#endif

#if defined(SYS_landlock_add_rule)
#define HS_NR_landlock_add_rule SYS_landlock_add_rule
#elif defined(__x86_64__) || defined(__aarch64__)
#define HS_NR_landlock_add_rule 445
#endif

#if defined(SYS_landlock_restrict_self)
#define HS_NR_landlock_restrict_self SYS_landlock_restrict_self
#elif defined(__x86_64__) || defined(__aarch64__)
#define HS_NR_landlock_restrict_self 446
#endif

/* Self-contained Landlock ABI v1..v10 definitions (immune to header drift) */
#define HS_LANDLOCK_MAX_ABI          10

#define HS_LANDLOCK_CREATE_RULESET_VERSION (1U << 0)
#define HS_LANDLOCK_RULE_PATH_BENEATH      1U

#define HS_LL_FS_EXECUTE             (1ULL << 0)
#define HS_LL_FS_WRITE_FILE          (1ULL << 1)
#define HS_LL_FS_READ_FILE           (1ULL << 2)
#define HS_LL_FS_READ_DIR            (1ULL << 3)
#define HS_LL_FS_REMOVE_DIR          (1ULL << 4)
#define HS_LL_FS_REMOVE_FILE         (1ULL << 5)
#define HS_LL_FS_MAKE_CHAR           (1ULL << 6)
#define HS_LL_FS_MAKE_DIR            (1ULL << 7)
#define HS_LL_FS_MAKE_REG            (1ULL << 8)
#define HS_LL_FS_MAKE_SOCK           (1ULL << 9)
#define HS_LL_FS_MAKE_FIFO           (1ULL << 10)
#define HS_LL_FS_MAKE_BLOCK          (1ULL << 11)
#define HS_LL_FS_MAKE_SYM            (1ULL << 12)
#define HS_LL_FS_REFER               (1ULL << 13) /* ABI v2+ */
#define HS_LL_FS_TRUNCATE            (1ULL << 14) /* ABI v3+ */
#define HS_LL_FS_IOCTL_DEV           (1ULL << 15) /* ABI v5+ */
#define HS_LL_FS_RESOLVE_UNIX        (1ULL << 16) /* ABI v9+ */

#define HS_LL_NET_BIND_TCP           (1ULL << 0)  /* ABI v4+ */
#define HS_LL_NET_CONNECT_TCP        (1ULL << 1)  /* ABI v4+ */
#define HS_LL_NET_BIND_UDP           (1ULL << 2)  /* ABI v10+ */
#define HS_LL_NET_CONNECT_SEND_UDP   (1ULL << 3)  /* ABI v10+ */

#define HS_LL_SCOPE_ABSTRACT_UNIX    (1ULL << 0)  /* ABI v6+ */
#define HS_LL_SCOPE_SIGNAL           (1ULL << 1)  /* ABI v6+ */

/* PR_SET_MDWE constants (Linux 6.3+) */
#ifndef HS_PR_SET_MDWE
#define HS_PR_SET_MDWE               65
#endif
#ifndef HS_PR_MDWE_REFUSE_EXEC_GAIN
#define HS_PR_MDWE_REFUSE_EXEC_GAIN  (1UL << 0)
#endif

/* Terminal injection & line-discipline ioctl requests */
#define HS_TIOCSTI                   0x5412U
#define HS_TIOCLINUX                 0x541CU
#define HS_TIOCSCTTY                 0x540EU
#define HS_TIOCSETD                  0x5423U

/* x32 ABI syscall bit */
#define HS_X32_SYSCALL_BIT           0x40000000U

/* Self-contained Landlock ruleset attr (ABI v1..v10 exact wire layout) */
struct hs_landlock_ruleset_attr {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
    uint64_t scoped;
    uint64_t quiet_access_fs;
    uint64_t quiet_access_net;
    uint64_t quiet_scoped;
};

struct hs_landlock_path_beneath_attr {
    uint64_t allowed_access;
    int32_t  parent_fd;
} __attribute__((packed));

/* Phase-2 confinement status returned to the Python worker */
struct hs_confinement_status {
    int32_t  landlock_abi;
    int32_t  landlock_active;
    int32_t  seccomp_active;
    int32_t  mdwe_active;
    int32_t  no_new_privs;
    int32_t  stdout_devnull;
    uint32_t bpf_insn_count;
    int32_t  err_code;
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
    uint64_t handled_scoped;
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct hs_landlock_ruleset_attr) == 48, "hs_landlock_ruleset_attr ABI size mismatch");
_Static_assert(sizeof(struct hs_landlock_path_beneath_attr) == 12, "hs_landlock_path_beneath_attr ABI size mismatch");
_Static_assert(sizeof(struct hs_confinement_status) == 56, "hs_confinement_status ABI size mismatch");
#endif

/* Pure unit-testable ABI helper: fills ruleset attr for ABI v1..v10, returns wire size */
size_t hs_landlock_fill_ruleset_attr(int abi, struct hs_landlock_ruleset_attr *out);

/* Probe live kernel Landlock ABI version (> 0 on success, -errno on failure) */
int hs_landlock_get_abi(void);

/* Phase-1 Landlock (launcher pre-exec): strictly read-only allowlist + /dev/null */
int hs_apply_landlock_phase1(
    const char *const *ro_exec_paths,
    size_t n_ro_exec,
    const char *const *ro_data_paths,
    size_t n_ro_data,
    int *out_abi
);

/* Phase-2 Landlock (worker post-import, pre-IPC): zero-path deny-all FS+Net+IPC */
int hs_apply_landlock_phase2(
    int *out_abi,
    struct hs_landlock_ruleset_attr *out_attr
);

/* Build strict x86-64 Seccomp-BPF filter into caller buffer; returns insn count or 0 on overflow */
struct sock_filter;
size_t hs_build_seccomp_bpf(struct sock_filter *out_prog, size_t max_insns);

/* Install strict x86-64 Seccomp-BPF filter on current process */
int hs_apply_seccomp_phase2(uint32_t *out_insn_count);

/* Redirect given FD to /dev/null (O_RDONLY / O_WRONLY / O_RDWR) */
int hs_redirect_fd_devnull(int target_fd, int oflag);

/* Securely scrub memory buffer (explicit_bzero + compiler barrier) */
void hs_explicit_bzero(void *ptr, size_t len);

/* Engage PR_SET_DUMPABLE=0 (called after parent /proc/<pid>/fd attestation, before untrusted IPC) */
int hs_lock_dumpable(void);

/* Engage full irreversible Phase-2 lockdown inside the Python worker */
int hs_engage_phase2_confinement(
    int redirect_stdout_devnull,
    int enable_mdwe,
    struct hs_confinement_status *out_status
);

#ifdef __cplusplus
}
#endif

#endif /* HS_CONFINEMENT_H */
