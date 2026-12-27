/* SPDX-License-Identifier: MIT
 *
 * HearthShell Pillar E — Kernel Containment Core Implementation (H9, RS-11..RS-14)
 *
 * Compiled into `libhs_confinement.so` (for Phase-2 lockdown inside the Python
 * worker) and linked into `hs_sandbox_launcher` (for Phase-1 pre-exec lockdown).
 *
 * Zero heap allocations (`malloc`/`calloc`/`realloc`/`free` completely absent).
 * Strict C11 (`-std=c11 -O3 -Wall -Wextra -Werror`), ASan/UBSan clean.
 */

#define _GNU_SOURCE

#include "hs_confinement.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef O_PATH
#define O_PATH 010000000
#endif

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif

#ifndef SECCOMP_FILTER_FLAG_TSYNC
#define SECCOMP_FILTER_FLAG_TSYNC (1UL << 0)
#endif

#if defined(__x86_64__) && !defined(__ILP32__)
#define HS_SECCOMP_SUPPORTED 1
#define HS_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define HS_SECCOMP_SUPPORTED 1
#define HS_AUDIT_ARCH AUDIT_ARCH_AARCH64
#elif defined(__riscv) && __riscv_xlen == 64
#define HS_SECCOMP_SUPPORTED 1
#define HS_AUDIT_ARCH AUDIT_ARCH_RISCV64
#elif defined(__powerpc64__) && defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define HS_SECCOMP_SUPPORTED 1
#define HS_AUDIT_ARCH AUDIT_ARCH_PPC64LE
#else
#define HS_SECCOMP_SUPPORTED 0
#endif

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define HS_ARG_LO(idx) ((uint32_t)offsetof(struct seccomp_data, args[(idx)]) + 4U)
#define HS_ARG_HI(idx) ((uint32_t)offsetof(struct seccomp_data, args[(idx)]))
#else
#define HS_ARG_LO(idx) ((uint32_t)offsetof(struct seccomp_data, args[(idx)]))
#define HS_ARG_HI(idx) ((uint32_t)offsetof(struct seccomp_data, args[(idx)]) + 4U)
#endif

/* ============================================================================
 * Secure Buffer Scrubbing (explicit_bzero + compiler barrier)
 * ============================================================================ */

void hs_explicit_bzero(void *ptr, size_t len) {
    if (ptr == NULL || len == 0) {
        return;
    }
    explicit_bzero(ptr, len);
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
}

int hs_lock_dumpable(void) {
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
        return -errno;
    }
    return 0;
}

/* ============================================================================
 * FD Redirection Helper (RS-12: FD 0/1/2 -> /dev/null)
 * ============================================================================ */

int hs_redirect_fd_devnull(int target_fd, int oflag) {
    if (target_fd < 0) {
        return -EINVAL;
    }
    int fd = open("/dev/null", oflag | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    if (fd != target_fd) {
        int rc = dup2(fd, target_fd);
        int saved = errno;
        close(fd);
        if (rc < 0) {
            return -saved;
        }
    } else {
        /* Clear FD_CLOEXEC so standard FDs remain open across execve if needed */
        int flags = fcntl(target_fd, F_GETFD);
        if (flags >= 0) {
            (void)fcntl(target_fd, F_SETFD, flags & ~FD_CLOEXEC);
        }
    }
    return 0;
}

/* ============================================================================
 * Self-Contained Landlock ABI v1..v10 Helpers
 * ============================================================================ */

int hs_landlock_get_abi(void) {
    long abi = syscall(
        HS_NR_landlock_create_ruleset,
        NULL,
        (size_t)0,
        (uint32_t)HS_LANDLOCK_CREATE_RULESET_VERSION
    );
    if (abi < 0) {
        return -errno;
    }
    if (abi > 0x7fffffffL) {
        return HS_LANDLOCK_MAX_ABI;
    }
    return (int)abi;
}

size_t hs_landlock_fill_ruleset_attr(int abi, struct hs_landlock_ruleset_attr *out) {
    if (out == NULL || abi < 1) {
        return 0;
    }

    memset(out, 0, sizeof(*out));
    int clamped = abi > HS_LANDLOCK_MAX_ABI ? HS_LANDLOCK_MAX_ABI : abi;

    /* ABI v1 FS baseline (bits 0..12) */
    uint64_t fs =
        HS_LL_FS_EXECUTE |
        HS_LL_FS_WRITE_FILE |
        HS_LL_FS_READ_FILE |
        HS_LL_FS_READ_DIR |
        HS_LL_FS_REMOVE_DIR |
        HS_LL_FS_REMOVE_FILE |
        HS_LL_FS_MAKE_CHAR |
        HS_LL_FS_MAKE_DIR |
        HS_LL_FS_MAKE_REG |
        HS_LL_FS_MAKE_SOCK |
        HS_LL_FS_MAKE_FIFO |
        HS_LL_FS_MAKE_BLOCK |
        HS_LL_FS_MAKE_SYM;

    if (clamped >= 2) {
        fs |= HS_LL_FS_REFER;
    }
    if (clamped >= 3) {
        fs |= HS_LL_FS_TRUNCATE;
    }
    if (clamped >= 5) {
        fs |= HS_LL_FS_IOCTL_DEV;
    }
    if (clamped >= 9) {
        fs |= HS_LL_FS_RESOLVE_UNIX;
    }
    out->handled_access_fs = fs;

    if (clamped >= 4) {
        uint64_t net = HS_LL_NET_BIND_TCP | HS_LL_NET_CONNECT_TCP;
        if (clamped >= 10) {
            net |= HS_LL_NET_BIND_UDP | HS_LL_NET_CONNECT_SEND_UDP;
        }
        out->handled_access_net = net;
    }

    if (clamped >= 6) {
        out->scoped = HS_LL_SCOPE_ABSTRACT_UNIX | HS_LL_SCOPE_SIGNAL;
    }

    /* Return exact kernel ABI wire size for `struct landlock_ruleset_attr` */
    if (clamped < 4) {
        return offsetof(struct hs_landlock_ruleset_attr, handled_access_net); /* 8 bytes */
    }
    if (clamped < 6) {
        return offsetof(struct hs_landlock_ruleset_attr, scoped);             /* 16 bytes */
    }
    if (clamped < 10) {
        return offsetof(struct hs_landlock_ruleset_attr, quiet_access_fs);    /* 24 bytes */
    }
    return sizeof(struct hs_landlock_ruleset_attr);                           /* 48 bytes */
}

static long hs_landlock_create_with_v6_fallback(
    int abi,
    struct hs_landlock_ruleset_attr *attr,
    size_t *attr_size_inout
) {
    long fd = syscall(
        HS_NR_landlock_create_ruleset,
        attr,
        *attr_size_inout,
        (uint32_t)0
    );
    if (fd >= 0) {
        return fd;
    }
    /* Future kernels may assign different layouts for ABI v9/v10 (>24 bytes).
     * Retry once with the released Linux ABI v6 ruleset layout (24 bytes). */
    if ((errno == EINVAL || errno == E2BIG) && abi > 6 && *attr_size_inout > 24) {
        struct hs_landlock_ruleset_attr v6_attr;
        size_t v6_size = hs_landlock_fill_ruleset_attr(6, &v6_attr);
        if (v6_size > 0) {
            long retry_fd = syscall(
                HS_NR_landlock_create_ruleset,
                &v6_attr,
                v6_size,
                (uint32_t)0
            );
            if (retry_fd >= 0) {
                *attr = v6_attr;
                *attr_size_inout = v6_size;
                return retry_fd;
            }
        }
    }
    return -1;
}

static int hs_landlock_add_path_rule(int ruleset_fd, const char *path, uint64_t allowed_dir_mask, uint64_t allowed_file_mask) {
    if (path == NULL || path[0] == '\0') {
        return 0;
    }
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT || errno == ENOTDIR) {
            return 0; /* Optional path absent on host; skip cleanly */
        }
        return -errno;
    }

    struct stat st;
    if (fstat(fd, &st) < 0) {
        int saved = errno;
        close(fd);
        return -saved;
    }

    struct hs_landlock_path_beneath_attr rule;
    memset(&rule, 0, sizeof(rule));
    rule.parent_fd = fd;
    rule.allowed_access = S_ISDIR(st.st_mode) ? allowed_dir_mask : allowed_file_mask;

    long rc = syscall(
        HS_NR_landlock_add_rule,
        ruleset_fd,
        (uint32_t)HS_LANDLOCK_RULE_PATH_BENEATH,
        &rule,
        (uint32_t)0
    );
    int saved = errno;
    close(fd);
    if (rc < 0) {
        return -saved;
    }
    return 0;
}

int hs_apply_landlock_phase1(
    const char *const *ro_exec_paths,
    size_t n_ro_exec,
    const char *const *ro_data_paths,
    size_t n_ro_data,
    int *out_abi
) {
    int abi = hs_landlock_get_abi();
    if (abi < 1) {
        if (out_abi != NULL) {
            *out_abi = abi;
        }
        return abi < 0 ? abi : -ENOSYS;
    }
    if (out_abi != NULL) {
        *out_abi = abi;
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return -errno;
    }

    struct hs_landlock_ruleset_attr attr;
    size_t attr_size = hs_landlock_fill_ruleset_attr(abi, &attr);
    if (attr_size == 0) {
        return -EINVAL;
    }

    long ruleset_fd = hs_landlock_create_with_v6_fallback(abi, &attr, &attr_size);
    if (ruleset_fd < 0) {
        return -errno;
    }

    const uint64_t dir_ro_exec  = (HS_LL_FS_READ_FILE | HS_LL_FS_READ_DIR | HS_LL_FS_EXECUTE) & attr.handled_access_fs;
    const uint64_t file_ro_exec = (HS_LL_FS_READ_FILE | HS_LL_FS_EXECUTE) & attr.handled_access_fs;
    const uint64_t dir_ro_data  = (HS_LL_FS_READ_FILE | HS_LL_FS_READ_DIR) & attr.handled_access_fs;
    const uint64_t file_ro_data = HS_LL_FS_READ_FILE & attr.handled_access_fs;
    const uint64_t devnull_mask = (HS_LL_FS_READ_FILE | HS_LL_FS_WRITE_FILE) & attr.handled_access_fs;

    int rc = 0;
    for (size_t i = 0; i < n_ro_exec; i++) {
        rc = hs_landlock_add_path_rule((int)ruleset_fd, ro_exec_paths[i], dir_ro_exec, file_ro_exec);
        if (rc < 0) {
            close((int)ruleset_fd);
            return rc;
        }
    }
    for (size_t i = 0; i < n_ro_data; i++) {
        rc = hs_landlock_add_path_rule((int)ruleset_fd, ro_data_paths[i], dir_ro_data, file_ro_data);
        if (rc < 0) {
            close((int)ruleset_fd);
            return rc;
        }
    }

    /* Permit /dev/null solely during Phase-1 startup; revoked completely in Phase-2 */
    rc = hs_landlock_add_path_rule((int)ruleset_fd, "/dev/null", devnull_mask, devnull_mask);
    if (rc < 0) {
        close((int)ruleset_fd);
        return rc;
    }

    long restrict_rc = syscall(HS_NR_landlock_restrict_self, (int)ruleset_fd, (uint32_t)0);
    int saved = errno;
    close((int)ruleset_fd);
    if (restrict_rc < 0) {
        return -saved;
    }
    return 0;
}

int hs_apply_landlock_phase2(
    int *out_abi,
    struct hs_landlock_ruleset_attr *out_attr
) {
    int abi = hs_landlock_get_abi();
    if (abi < 1) {
        if (out_abi != NULL) {
            *out_abi = abi;
        }
        return abi < 0 ? abi : -ENOSYS;
    }
    if (out_abi != NULL) {
        *out_abi = abi;
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return -errno;
    }

    struct hs_landlock_ruleset_attr attr;
    size_t attr_size = hs_landlock_fill_ruleset_attr(abi, &attr);
    if (attr_size == 0) {
        return -EINVAL;
    }
    /* Zero-path ruleset: ZERO FS open rights, ZERO TCP/UDP rights, ZERO IPC scopes */
    long ruleset_fd = hs_landlock_create_with_v6_fallback(abi, &attr, &attr_size);
    if (ruleset_fd < 0) {
        return -errno;
    }
    if (out_attr != NULL) {
        *out_attr = attr;
    }

    long restrict_rc = syscall(HS_NR_landlock_restrict_self, (int)ruleset_fd, (uint32_t)0);
    int saved = errno;
    close((int)ruleset_fd);
    if (restrict_rc < 0) {
        return -saved;
    }
    return 0;
}

/* ============================================================================
 * Strict Multi-Arch Default-Deny Seccomp-BPF Allowlist Builder & Installer (RS-13)
 * ============================================================================ */

#if HS_SECCOMP_SUPPORTED

static int emit_insn(
    struct sock_filter *prog,
    size_t *idx,
    size_t max_insns,
    struct sock_filter insn
) {
    if (*idx >= max_insns) {
        return -1;
    }
    prog[*idx] = insn;
    (*idx)++;
    return 0;
}

size_t hs_build_seccomp_bpf(struct sock_filter *out_prog, size_t max_insns) {
    if (out_prog == NULL || max_insns < 32) {
        return 0;
    }

    const uint32_t ret_eperm = (uint32_t)(SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));
    size_t n = 0;

    /* 1. Audit architecture == HS_AUDIT_ARCH (kill immediately on wrong arch) */
    if (emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, arch))) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, HS_AUDIT_ARCH, 1, 0)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS)) < 0) {
        return 0;
    }

    /* 2. Load syscall number */
    if (emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr))) < 0) {
        return 0;
    }

#if defined(__x86_64__)
    /* 3. Reject x32 ABI (nr >= 0x40000000) with EPERM (RS-13) */
    if (emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, HS_X32_SYSCALL_BIT, 0, 1)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_eperm)) < 0) {
        return 0;
    }
#endif

    /* 4. prctl: allow ONLY PR_SET_DUMPABLE (4) with arg1 == 0 (full 64-bit check);
     * deny PR_SET_DUMPABLE=1, PR_SET_PDEATHSIG=0, PR_SET_PTRACER, PR_SET_MM, etc. */
    if (emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_prctl, 0, 10)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, HS_ARG_LO(0))) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)PR_SET_DUMPABLE, 0, 6)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, HS_ARG_HI(0))) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0U, 0, 4)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, HS_ARG_LO(1))) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0U, 0, 2)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, HS_ARG_HI(1))) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0U, 1, 0)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_eperm)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)) < 0) {
        return 0;
    }

    /* 5. W^X guard via BPF_JSET against PROT_EXEC (0x4) on mmap and mprotect (RS-13) */
    const uint32_t wx_syscalls[2] = { (uint32_t)SYS_mmap, (uint32_t)SYS_mprotect };
    for (size_t i = 0; i < 2; i++) {
        if (emit_insn(out_prog, &n, max_insns,
                (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, wx_syscalls[i], 0, 4)) < 0 ||
            emit_insn(out_prog, &n, max_insns,
                (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, HS_ARG_LO(2))) < 0 ||
            emit_insn(out_prog, &n, max_insns,
                (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, (uint32_t)PROT_EXEC, 0, 1)) < 0 ||
            emit_insn(out_prog, &n, max_insns,
                (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_eperm)) < 0 ||
            emit_insn(out_prog, &n, max_insns,
                (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)) < 0) {
            return 0;
        }
    }

    /* 6. Strict Phase-2 allowlist: pure compute, existing-FD pipe I/O, memory, time, exit */
    static const uint32_t allowed_syscalls[] = {
        /* Existing-FD IPC pipe I/O & status */
        (uint32_t)SYS_read,
        (uint32_t)SYS_write,
        (uint32_t)SYS_readv,
        (uint32_t)SYS_writev,
        (uint32_t)SYS_pread64,
        (uint32_t)SYS_pwrite64,
        (uint32_t)SYS_lseek,
#if defined(__powerpc64__) && defined(SYS__llseek)
        (uint32_t)SYS__llseek,
#endif
        (uint32_t)SYS_close,
        (uint32_t)SYS_fstat,
        /* Heap & virtual memory (non-executable mmap/mprotect handled above) */
        (uint32_t)SYS_brk,
        (uint32_t)SYS_munmap,
        (uint32_t)SYS_mremap,
        (uint32_t)SYS_madvise,
        /* Clocks, timers & entropy */
        (uint32_t)SYS_clock_gettime,
        (uint32_t)SYS_clock_getres,
        (uint32_t)SYS_gettimeofday,
        (uint32_t)SYS_nanosleep,
        (uint32_t)SYS_clock_nanosleep,
        (uint32_t)SYS_times,
        (uint32_t)SYS_getrandom,
        /* Synchronization & signal delivery for Python/libc runtime */
        (uint32_t)SYS_futex,
        (uint32_t)SYS_sched_yield,
        (uint32_t)SYS_rt_sigaction,
        (uint32_t)SYS_rt_sigprocmask,
        (uint32_t)SYS_rt_sigreturn,
        (uint32_t)SYS_sigaltstack,
        (uint32_t)SYS_restart_syscall,
        /* Read-only process identity & resource accounting */
        (uint32_t)SYS_getpid,
        (uint32_t)SYS_gettid,
        (uint32_t)SYS_getuid,
        (uint32_t)SYS_geteuid,
        (uint32_t)SYS_getgid,
        (uint32_t)SYS_getegid,
        (uint32_t)SYS_getrusage,
        /* Pipe readiness polling (already-open FDs only) */
#ifdef SYS_poll
        (uint32_t)SYS_poll,
#endif
#ifdef SYS_ppoll
        (uint32_t)SYS_ppoll,
#endif
#ifdef SYS_select
        (uint32_t)SYS_select,
#endif
#ifdef SYS_pselect6
        (uint32_t)SYS_pselect6,
#endif
        /* Clean termination */
        (uint32_t)SYS_exit,
        (uint32_t)SYS_exit_group
    };

    const size_t n_allowed = sizeof(allowed_syscalls) / sizeof(allowed_syscalls[0]);
    for (size_t i = 0; i < n_allowed; i++) {
        if (emit_insn(out_prog, &n, max_insns,
                (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, allowed_syscalls[i], 0, 1)) < 0 ||
            emit_insn(out_prog, &n, max_insns,
                (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)) < 0) {
            return 0;
        }
    }

    /* 7. Default-deny everything else with deterministic EPERM */
    if (emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_eperm)) < 0) {
        return 0;
    }

    return n;
}

int hs_apply_seccomp_phase2(uint32_t *out_insn_count) {
    struct sock_filter filter[512];
    size_t count = hs_build_seccomp_bpf(filter, sizeof(filter) / sizeof(filter[0]));
    if (count == 0 || count > 0xffffU) {
        return -EINVAL;
    }
    if (out_insn_count != NULL) {
        *out_insn_count = (uint32_t)count;
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return -errno;
    }

    struct sock_fprog fprog;
    fprog.len = (unsigned short)count;
    fprog.filter = filter;

    long rc = syscall(
        HS_NR_seccomp,
        (unsigned int)SECCOMP_SET_MODE_FILTER,
        (unsigned int)SECCOMP_FILTER_FLAG_TSYNC,
        &fprog
    );
    if (rc < 0 && (errno == ENOSYS || errno == EINVAL)) {
        /* Fallback without TSYNC on kernels where TSYNC is unavailable */
        rc = syscall(
            HS_NR_seccomp,
            (unsigned int)SECCOMP_SET_MODE_FILTER,
            (unsigned int)0,
            &fprog
        );
    }
    if (rc < 0) {
        return -errno;
    }
    return 0;
}

#else /* !HS_SECCOMP_SUPPORTED */

size_t hs_build_seccomp_bpf(struct sock_filter *out_prog, size_t max_insns) {
    (void)out_prog;
    (void)max_insns;
    return 0;
}

int hs_apply_seccomp_phase2(uint32_t *out_insn_count) {
    if (out_insn_count != NULL) {
        *out_insn_count = 0;
    }
    return -ENOTSUP;
}

#endif /* HS_SECCOMP_SUPPORTED */

/* ============================================================================
 * Phase-2 Atomic Lockdown Entrypoint (called inside Python worker pre-IPC)
 * ============================================================================ */

int hs_engage_phase2_confinement(
    int redirect_stdout_devnull,
    int enable_mdwe,
    struct hs_confinement_status *out_status
) {
    struct hs_confinement_status st;
    memset(&st, 0, sizeof(st));

    /* 1. Ensure FD 1 (stdout) points strictly to /dev/null BEFORE Landlock/Seccomp (RS-12) */
    if (redirect_stdout_devnull) {
        int rrc = hs_redirect_fd_devnull(STDOUT_FILENO, O_WRONLY);
        if (rrc < 0) {
            st.err_code = rrc;
            if (out_status != NULL) {
                *out_status = st;
            }
            return rrc;
        }
        st.stdout_devnull = 1;
    }

    /* 2. Lock PR_SET_NO_NEW_PRIVS (PR_SET_DUMPABLE=0 is locked right after parent /proc/<pid>/fd attestation) */
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        st.err_code = -errno;
        if (out_status != NULL) {
            *out_status = st;
        }
        return st.err_code;
    }
    st.no_new_privs = 1;

    /* 3. Enable kernel W^X PR_SET_MDWE where supported (Linux 6.3+) */
    if (enable_mdwe) {
        if (prctl(HS_PR_SET_MDWE, HS_PR_MDWE_REFUSE_EXEC_GAIN, 0, 0, 0) == 0) {
            st.mdwe_active = 1;
        } else {
            st.mdwe_active = 0;
        }
    }

    /* 4. Phase-2 Landlock: empty zero-path deny-all FS + Net + IPC ruleset (mandatory) */
    int abi = 0;
    struct hs_landlock_ruleset_attr attr;
    memset(&attr, 0, sizeof(attr));
    int ll_rc = hs_apply_landlock_phase2(&abi, &attr);
    st.landlock_abi = abi;
    if (ll_rc < 0) {
        st.err_code = ll_rc;
        if (out_status != NULL) {
            *out_status = st;
        }
        return ll_rc;
    }
    st.landlock_active = 1;
    st.handled_access_fs = attr.handled_access_fs;
    st.handled_access_net = attr.handled_access_net;
    st.handled_scoped = attr.scoped;

    /* 5. Strict x86-64 Seccomp-BPF filter (mandatory) */
    uint32_t insns = 0;
    int sc_rc = hs_apply_seccomp_phase2(&insns);
    st.bpf_insn_count = insns;
    if (sc_rc < 0) {
        st.err_code = sc_rc;
        if (out_status != NULL) {
            *out_status = st;
        }
        return sc_rc;
    }
    st.seccomp_active = 1;
    st.err_code = 0;

    if (out_status != NULL) {
        *out_status = st;
    }
    return 0;
}
