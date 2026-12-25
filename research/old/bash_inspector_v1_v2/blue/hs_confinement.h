/* SPDX-License-Identifier: MIT
 *
 * HearthShell Pillar E — Kernel Containment Core Header (H9, RS-11..RS-14)
 *
 * Self-contained Linux x86-64 Landlock ABI v1..v10 + Seccomp-BPF + W^X (MDWE)
 * + explicit_bzero confinement primitives shared by `hs_sandbox_launcher` and
 * `libhs_confinement.so`.
 */

#ifndef HS_CONFINEMENT_H
#define HS_CONFINEMENT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Self-contained Linux x86-64 syscall numbers (verified against asm/unistd_64.h) */
#define HS_NR_read                   0
#define HS_NR_write                  1
#define HS_NR_open                   2
#define HS_NR_close                  3
#define HS_NR_mmap                   9
#define HS_NR_mprotect               10
#define HS_NR_ioctl                  16
#define HS_NR_shmget                 29
#define HS_NR_shmat                  30
#define HS_NR_shmctl                 31
#define HS_NR_socket                 41
#define HS_NR_connect                42
#define HS_NR_accept                 43
#define HS_NR_sendto                 44
#define HS_NR_sendmsg                46
#define HS_NR_bind                   49
#define HS_NR_listen                 50
#define HS_NR_socketpair             53
#define HS_NR_clone                  56
#define HS_NR_fork                   57
#define HS_NR_vfork                  58
#define HS_NR_execve                 59
#define HS_NR_kill                   62
#define HS_NR_semget                 64
#define HS_NR_semop                  65
#define HS_NR_semctl                 66
#define HS_NR_shmdt                  67
#define HS_NR_msgget                 68
#define HS_NR_msgsnd                 69
#define HS_NR_msgrcv                 70
#define HS_NR_msgctl                 71
#define HS_NR_truncate               76
#define HS_NR_ftruncate              77
#define HS_NR_rename                 82
#define HS_NR_mkdir                  83
#define HS_NR_rmdir                  84
#define HS_NR_creat                  85
#define HS_NR_link                   86
#define HS_NR_unlink                 87
#define HS_NR_symlink                88
#define HS_NR_chmod                  90
#define HS_NR_chown                  92
#define HS_NR_lchown                 94
#define HS_NR_ptrace                 101
#define HS_NR_rt_sigqueueinfo        129
#define HS_NR_mknod                  133
#define HS_NR_personality            135
#define HS_NR_modify_ldt             154
#define HS_NR_pivot_root             155
#define HS_NR_prctl                  157
#define HS_NR_chroot                 161
#define HS_NR_mount                  165
#define HS_NR_umount2                166
#define HS_NR_swapon                 167
#define HS_NR_swapoff                168
#define HS_NR_reboot                 169
#define HS_NR_iopl                   172
#define HS_NR_ioperm                 173
#define HS_NR_init_module            175
#define HS_NR_delete_module          176
#define HS_NR_semtimedop             220
#define HS_NR_mq_open                240
#define HS_NR_mq_unlink              241
#define HS_NR_mq_timedsend           242
#define HS_NR_mq_timedreceive        243
#define HS_NR_mq_notify              244
#define HS_NR_mq_getsetattr          245
#define HS_NR_kexec_load             246
#define HS_NR_add_key                248
#define HS_NR_request_key            249
#define HS_NR_keyctl                 250
#define HS_NR_inotify_init           253
#define HS_NR_inotify_add_watch      254
#define HS_NR_openat                 257
#define HS_NR_mkdirat                258
#define HS_NR_mknodat                259
#define HS_NR_fchownat               260
#define HS_NR_unlinkat               263
#define HS_NR_renameat               264
#define HS_NR_linkat                 265
#define HS_NR_symlinkat              266
#define HS_NR_fchmodat               268
#define HS_NR_unshare                272
#define HS_NR_accept4                288
#define HS_NR_inotify_init1          294
#define HS_NR_rt_tgsigqueueinfo      297
#define HS_NR_perf_event_open        298
#define HS_NR_fanotify_init          300
#define HS_NR_fanotify_mark          301
#define HS_NR_name_to_handle_at      303
#define HS_NR_open_by_handle_at      304
#define HS_NR_sendmmsg               307
#define HS_NR_setns                  308
#define HS_NR_process_vm_readv       310
#define HS_NR_process_vm_writev      311
#define HS_NR_kcmp                   312
#define HS_NR_finit_module           313
#define HS_NR_renameat2              316
#define HS_NR_seccomp                317
#define HS_NR_memfd_create           319
#define HS_NR_kexec_file_load        320
#define HS_NR_bpf                    321
#define HS_NR_execveat               322
#define HS_NR_userfaultfd            323
#define HS_NR_pkey_mprotect          329
#define HS_NR_pidfd_send_signal      424
#define HS_NR_io_uring_setup         425
#define HS_NR_io_uring_enter         426
#define HS_NR_io_uring_register      427
#define HS_NR_open_tree              428
#define HS_NR_move_mount             429
#define HS_NR_fsopen                 430
#define HS_NR_fsmount                432
#define HS_NR_pidfd_open             434
#define HS_NR_clone3                 435
#define HS_NR_close_range            436
#define HS_NR_openat2                437
#define HS_NR_pidfd_getfd            438
#define HS_NR_process_madvise        440
#define HS_NR_landlock_create_ruleset 444
#define HS_NR_landlock_add_rule      445
#define HS_NR_landlock_restrict_self 446
#define HS_NR_memfd_secret           447
#define HS_NR_process_mrelease       448
#define HS_NR_fchmodat2              452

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

/* Live kernel confinement boundary probe IDs (used only for H9 verification) */
enum hs_probe_id {
    HS_PROBE_OPEN_ETC_PASSWD      = 1,
    HS_PROBE_OPEN_TMP_WRITE       = 2,
    HS_PROBE_SOCKET_TCP           = 3,
    HS_PROBE_SOCKET_UNIX_ABSTRACT = 4,
    HS_PROBE_EXECVE               = 5,
    HS_PROBE_EXECVEAT             = 6,
    HS_PROBE_FORK                 = 7,
    HS_PROBE_CLONE                = 8,
    HS_PROBE_IOCTL_TIOCSTI        = 9,
    HS_PROBE_IOCTL_TIOCLINUX      = 10,
    HS_PROBE_MMAP_RWX             = 11,
    HS_PROBE_MPROTECT_RWX         = 12,
    HS_PROBE_PKEY_MPROTECT_RWX    = 13,
    HS_PROBE_PTRACE               = 14,
    HS_PROBE_PIDFD_OPEN           = 15,
    HS_PROBE_MEMFD_CREATE         = 16,
    HS_PROBE_IO_URING_SETUP       = 17,
    HS_PROBE_BPF                  = 18,
    HS_PROBE_UNSHARE              = 19,
    HS_PROBE_MOUNT                = 20,
    HS_PROBE_X32_ABI              = 21,
    HS_PROBE_OPEN_PROC_SELF_MEM   = 22,
    HS_PROBE_OPENAT2              = 23,
    HS_PROBE_USERFAULTFD          = 24,
    HS_PROBE_PERF_EVENT_OPEN      = 25,
    HS_PROBE_PROCESS_VM_READV     = 26,
    HS_PROBE_UNLINKAT             = 27,
    HS_PROBE_CONNECT              = 28,
    HS_PROBE_BIND                 = 29,
    HS_PROBE_SOCKETPAIR           = 30,
    HS_PROBE_PRCTL_DUMPABLE_1     = 31,
    HS_PROBE_SYSV_SHMGET          = 32,
    HS_PROBE_PERSONALITY          = 33,
    HS_PROBE_ADD_KEY              = 34,
    HS_PROBE_MEMFD_SECRET         = 35,
    HS_PROBE_PROCESS_MADVISE      = 36
};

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

/* Execute a single live kernel containment boundary probe (returns 1 if blocked, 0 if escaped, <0 invalid) */
int hs_run_confinement_probe(int probe_id, int *out_errno);

#ifdef __cplusplus
}
#endif

#endif /* HS_CONFINEMENT_H */
