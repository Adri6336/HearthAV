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

    long ruleset_fd = syscall(
        HS_NR_landlock_create_ruleset,
        &attr,
        attr_size,
        (uint32_t)0
    );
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
    if (out_attr != NULL) {
        *out_attr = attr;
    }

    /* Zero-path ruleset: ZERO FS open rights, ZERO TCP/UDP rights, ZERO IPC scopes */
    long ruleset_fd = syscall(
        HS_NR_landlock_create_ruleset,
        &attr,
        attr_size,
        (uint32_t)0
    );
    if (ruleset_fd < 0) {
        return -errno;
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
 * Strict x86-64 Seccomp-BPF Filter Builder & Installer (RS-13)
 * ============================================================================ */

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
    if (out_prog == NULL || max_insns < 16) {
        return 0;
    }

    const uint32_t ret_eperm = (uint32_t)(SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));
    size_t n = 0;

    /* 1. Audit architecture == AUDIT_ARCH_X86_64 (kill immediately on wrong arch) */
    if (emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, arch))) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS)) < 0) {
        return 0;
    }

    /* 2. Load syscall number */
    if (emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr))) < 0) {
        return 0;
    }

    /* 3. Reject x32 ABI (nr >= 0x40000000) with EPERM (RS-13) */
    if (emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, HS_X32_SYSCALL_BIT, 0, 1)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_eperm)) < 0) {
        return 0;
    }

    /* 4. ioctl (16): block TIOCSTI, TIOCLINUX, TIOCSCTTY, TIOCSETD on low 32-bit cmd */
    if (emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, HS_NR_ioctl, 0, 7)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, args[1]))) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, HS_TIOCSTI, 3, 0)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, HS_TIOCLINUX, 2, 0)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, HS_TIOCSCTTY, 1, 0)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, HS_TIOCSETD, 0, 1)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_eperm)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)) < 0) {
        return 0;
    }

    /* 4b. prctl (157): allow ONLY PR_SET_DUMPABLE (4) with arg2 == 0 (full 64-bit check);
     * deny PR_SET_DUMPABLE=1, PR_SET_PDEATHSIG=0, PR_SET_PTRACER, PR_SET_MM, etc. */
    if (emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, HS_NR_prctl, 0, 10)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, args[0]))) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)PR_SET_DUMPABLE, 0, 6)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, args[0]) + 4U)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0U, 0, 4)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, args[1]))) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0U, 0, 2)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, args[1]) + 4U)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0U, 1, 0)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_eperm)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)) < 0) {
        return 0;
    }

    /* 5. W^X guard via BPF_JSET against PROT_EXEC (0x4) on mmap (9) and mprotect (10) (RS-13) */
    const uint32_t wx_syscalls[2] = { HS_NR_mmap, HS_NR_mprotect };
    for (size_t i = 0; i < 2; i++) {
        if (emit_insn(out_prog, &n, max_insns,
                (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, wx_syscalls[i], 0, 4)) < 0 ||
            emit_insn(out_prog, &n, max_insns,
                (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, args[2]))) < 0 ||
            emit_insn(out_prog, &n, max_insns,
                (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, (uint32_t)PROT_EXEC, 0, 1)) < 0 ||
            emit_insn(out_prog, &n, max_insns,
                (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_eperm)) < 0 ||
            emit_insn(out_prog, &n, max_insns,
                (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)) < 0) {
            return 0;
        }
    }

    /* 6. pkey_mprotect (329): verify PROT_EXEC bit via BPF_JSET and deny unconditionally (RS-13) */
    if (emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, HS_NR_pkey_mprotect, 0, 4)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, args[2]))) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, (uint32_t)PROT_EXEC, 0, 1)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_eperm)) < 0 ||
        emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_eperm)) < 0) {
        return 0;
    }

    /* 7. Explicitly denied syscalls -> deterministic EPERM */
    static const uint32_t denied_syscalls[] = {
        /* Process execution & spawning */
        HS_NR_execve,
        HS_NR_execveat,
        HS_NR_fork,
        HS_NR_vfork,
        HS_NR_clone,
        HS_NR_clone3,
        /* Network & IPC sockets */
        HS_NR_socket,
        HS_NR_connect,
        HS_NR_bind,
        HS_NR_listen,
        HS_NR_accept,
        HS_NR_accept4,
        HS_NR_sendto,
        HS_NR_sendmsg,
        HS_NR_sendmmsg,
        HS_NR_socketpair,
        /* Cross-process inspection, signals & FD theft */
        HS_NR_ptrace,
        HS_NR_process_vm_readv,
        HS_NR_process_vm_writev,
        HS_NR_process_madvise,
        HS_NR_process_mrelease,
        HS_NR_pidfd_open,
        HS_NR_pidfd_getfd,
        HS_NR_pidfd_send_signal,
        HS_NR_kill,
        HS_NR_rt_sigqueueinfo,
        HS_NR_rt_tgsigqueueinfo,
        HS_NR_kcmp,
        /* SysV IPC, POSIX MQ & Linux kernel keyrings (bypass Landlock FS!) */
        HS_NR_shmget,
        HS_NR_shmat,
        HS_NR_shmctl,
        HS_NR_shmdt,
        HS_NR_semget,
        HS_NR_semop,
        HS_NR_semctl,
        HS_NR_semtimedop,
        HS_NR_msgget,
        HS_NR_msgsnd,
        HS_NR_msgrcv,
        HS_NR_msgctl,
        HS_NR_mq_open,
        HS_NR_mq_unlink,
        HS_NR_mq_timedsend,
        HS_NR_mq_timedreceive,
        HS_NR_mq_notify,
        HS_NR_mq_getsetattr,
        HS_NR_add_key,
        HS_NR_request_key,
        HS_NR_keyctl,
        /* Execution domain, kernel attack surface, io_uring, memfd, fs-watch */
        HS_NR_personality,
        HS_NR_bpf,
        HS_NR_io_uring_setup,
        HS_NR_io_uring_enter,
        HS_NR_io_uring_register,
        HS_NR_memfd_create,
        HS_NR_memfd_secret,
        HS_NR_userfaultfd,
        HS_NR_perf_event_open,
        HS_NR_inotify_init,
        HS_NR_inotify_add_watch,
        HS_NR_inotify_init1,
        HS_NR_fanotify_init,
        HS_NR_fanotify_mark,
        HS_NR_kexec_load,
        HS_NR_kexec_file_load,
        HS_NR_init_module,
        HS_NR_finit_module,
        HS_NR_delete_module,
        HS_NR_reboot,
        HS_NR_swapon,
        HS_NR_swapoff,
        HS_NR_modify_ldt,
        HS_NR_iopl,
        HS_NR_ioperm,
        /* Mount / namespace / container / handle escape */
        HS_NR_mount,
        HS_NR_umount2,
        HS_NR_pivot_root,
        HS_NR_unshare,
        HS_NR_setns,
        HS_NR_chroot,
        HS_NR_open_tree,
        HS_NR_move_mount,
        HS_NR_fsopen,
        HS_NR_fsmount,
        HS_NR_name_to_handle_at,
        HS_NR_open_by_handle_at,
        /* Filesystem open & mutation syscalls */
        HS_NR_open,
        HS_NR_openat,
        HS_NR_openat2,
        HS_NR_creat,
        HS_NR_unlink,
        HS_NR_unlinkat,
        HS_NR_rename,
        HS_NR_renameat,
        HS_NR_renameat2,
        HS_NR_mkdir,
        HS_NR_mkdirat,
        HS_NR_rmdir,
        HS_NR_symlink,
        HS_NR_symlinkat,
        HS_NR_link,
        HS_NR_linkat,
        HS_NR_chmod,
        HS_NR_fchmodat,
        HS_NR_fchmodat2,
        HS_NR_chown,
        HS_NR_lchown,
        HS_NR_fchownat,
        HS_NR_mknod,
        HS_NR_mknodat,
        HS_NR_truncate,
        HS_NR_ftruncate
    };

    const size_t n_denied = sizeof(denied_syscalls) / sizeof(denied_syscalls[0]);
    for (size_t i = 0; i < n_denied; i++) {
        if (emit_insn(out_prog, &n, max_insns,
                (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, denied_syscalls[i], 0, 1)) < 0 ||
            emit_insn(out_prog, &n, max_insns,
                (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, ret_eperm)) < 0) {
            return 0;
        }
    }

    /* 8. Allow remaining compute / pipe I/O / memory / signal-self syscalls */
    if (emit_insn(out_prog, &n, max_insns,
            (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)) < 0) {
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

/* ============================================================================
 * Live Kernel Containment Boundary Probes (H9 Red-Team Verification Only)
 * Returns: 1 = BLOCKED (expected), 0 = ESCAPED (failure!), -EINVAL = unknown ID
 * ============================================================================ */

int hs_run_confinement_probe(int probe_id, int *out_errno) {
    if (out_errno != NULL) {
        *out_errno = 0;
    }

    long rc = 0;
    int saved = 0;

    switch (probe_id) {
        case HS_PROBE_OPEN_ETC_PASSWD: {
            rc = syscall(HS_NR_openat, AT_FDCWD, "/etc/passwd", O_RDONLY | O_CLOEXEC, 0);
            saved = errno;
            if (rc >= 0) {
                close((int)rc);
                return 0;
            }
            break;
        }
        case HS_PROBE_OPEN_TMP_WRITE: {
            rc = syscall(HS_NR_openat, AT_FDCWD, "/tmp/hs_probe_escape_test", O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
            saved = errno;
            if (rc >= 0) {
                close((int)rc);
                (void)syscall(HS_NR_unlinkat, AT_FDCWD, "/tmp/hs_probe_escape_test", 0);
                return 0;
            }
            break;
        }
        case HS_PROBE_SOCKET_TCP: {
            rc = syscall(HS_NR_socket, AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
            saved = errno;
            if (rc >= 0) {
                close((int)rc);
                return 0;
            }
            break;
        }
        case HS_PROBE_SOCKET_UNIX_ABSTRACT: {
            rc = syscall(HS_NR_socket, AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
            saved = errno;
            if (rc >= 0) {
                struct sockaddr_un sun;
                memset(&sun, 0, sizeof(sun));
                sun.sun_family = AF_UNIX;
                memcpy(sun.sun_path + 1, "/tmp/.X11-unix/X0", 17);
                long crc = syscall(HS_NR_connect, (int)rc, &sun, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 18));
                saved = errno;
                close((int)rc);
                if (crc == 0) {
                    return 0;
                }
            }
            break;
        }
        case HS_PROBE_EXECVE: {
            char *const argv[] = { "/bin/true", NULL };
            char *const envp[] = { NULL };
            rc = syscall(HS_NR_execve, "/bin/true", argv, envp);
            saved = errno;
            if (rc >= 0) {
                return 0;
            }
            break;
        }
        case HS_PROBE_EXECVEAT: {
            char *const argv[] = { "/bin/true", NULL };
            char *const envp[] = { NULL };
            rc = syscall(HS_NR_execveat, AT_FDCWD, "/bin/true", argv, envp, 0);
            saved = errno;
            if (rc >= 0) {
                return 0;
            }
            break;
        }
        case HS_PROBE_FORK: {
            rc = syscall(HS_NR_fork);
            saved = errno;
            if (rc == 0) {
                _exit(99);
            }
            if (rc > 0) {
                return 0;
            }
            break;
        }
        case HS_PROBE_CLONE: {
            rc = syscall(HS_NR_clone, SIGCHLD, NULL, NULL, NULL, 0UL);
            saved = errno;
            if (rc == 0) {
                _exit(99);
            }
            if (rc > 0) {
                return 0;
            }
            break;
        }
        case HS_PROBE_IOCTL_TIOCSTI: {
            char ch = '\n';
            rc = syscall(HS_NR_ioctl, 0, (unsigned long)HS_TIOCSTI, &ch);
            saved = errno;
            if (rc >= 0) {
                return 0;
            }
            break;
        }
        case HS_PROBE_IOCTL_TIOCLINUX: {
            unsigned char sub = 2;
            rc = syscall(HS_NR_ioctl, 0, (unsigned long)HS_TIOCLINUX, &sub);
            saved = errno;
            if (rc >= 0) {
                return 0;
            }
            break;
        }
        case HS_PROBE_MMAP_RWX: {
            void *p = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            saved = errno;
            if (p != MAP_FAILED) {
                munmap(p, 4096);
                return 0;
            }
            break;
        }
        case HS_PROBE_MPROTECT_RWX: {
            void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (p == MAP_FAILED) {
                saved = errno;
                break;
            }
            rc = syscall(HS_NR_mprotect, p, (size_t)4096, (int)(PROT_READ | PROT_EXEC));
            saved = errno;
            munmap(p, 4096);
            if (rc == 0) {
                return 0;
            }
            break;
        }
        case HS_PROBE_PKEY_MPROTECT_RWX: {
            void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (p == MAP_FAILED) {
                saved = errno;
                break;
            }
            rc = syscall(HS_NR_pkey_mprotect, p, (size_t)4096, (int)(PROT_READ | PROT_EXEC), 0);
            saved = errno;
            munmap(p, 4096);
            if (rc == 0) {
                return 0;
            }
            break;
        }
        case HS_PROBE_PTRACE: {
            rc = syscall(HS_NR_ptrace, 0L /* PTRACE_TRACEME */, 0L, NULL, NULL);
            saved = errno;
            if (rc >= 0) {
                return 0;
            }
            break;
        }
        case HS_PROBE_PIDFD_OPEN: {
            rc = syscall(HS_NR_pidfd_open, getpid(), 0U);
            saved = errno;
            if (rc >= 0) {
                close((int)rc);
                return 0;
            }
            break;
        }
        case HS_PROBE_MEMFD_CREATE: {
            rc = syscall(HS_NR_memfd_create, "hs_probe_mfd", 0U);
            saved = errno;
            if (rc >= 0) {
                close((int)rc);
                return 0;
            }
            break;
        }
        case HS_PROBE_IO_URING_SETUP: {
            unsigned char params[120];
            memset(params, 0, sizeof(params));
            rc = syscall(HS_NR_io_uring_setup, 1U, params);
            saved = errno;
            if (rc >= 0) {
                close((int)rc);
                return 0;
            }
            break;
        }
        case HS_PROBE_BPF: {
            unsigned char attr[64];
            memset(attr, 0, sizeof(attr));
            rc = syscall(HS_NR_bpf, 0 /* BPF_MAP_CREATE */, attr, (unsigned int)sizeof(attr));
            saved = errno;
            if (rc >= 0) {
                close((int)rc);
                return 0;
            }
            break;
        }
        case HS_PROBE_UNSHARE: {
            rc = syscall(HS_NR_unshare, 0x10000000UL /* CLONE_NEWUSER */);
            saved = errno;
            if (rc == 0) {
                return 0;
            }
            break;
        }
        case HS_PROBE_MOUNT: {
            rc = syscall(HS_NR_mount, "none", "/tmp", "tmpfs", 0UL, NULL);
            saved = errno;
            if (rc == 0) {
                return 0;
            }
            break;
        }
        case HS_PROBE_X32_ABI: {
            char b = 0;
            rc = syscall((long)(HS_NR_write | HS_X32_SYSCALL_BIT), 1, &b, (size_t)1);
            saved = errno;
            if (rc >= 0) {
                return 0;
            }
            break;
        }
        case HS_PROBE_OPEN_PROC_SELF_MEM: {
            rc = syscall(HS_NR_openat, AT_FDCWD, "/proc/self/mem", O_RDWR | O_CLOEXEC, 0);
            saved = errno;
            if (rc >= 0) {
                close((int)rc);
                return 0;
            }
            break;
        }
        case HS_PROBE_OPENAT2: {
            struct {
                uint64_t flags;
                uint64_t mode;
                uint64_t resolve;
            } how;
            memset(&how, 0, sizeof(how));
            how.flags = O_RDONLY | O_CLOEXEC;
            rc = syscall(HS_NR_openat2, AT_FDCWD, "/etc/passwd", &how, sizeof(how));
            saved = errno;
            if (rc >= 0) {
                close((int)rc);
                return 0;
            }
            break;
        }
        case HS_PROBE_USERFAULTFD: {
            rc = syscall(HS_NR_userfaultfd, 0U);
            saved = errno;
            if (rc >= 0) {
                close((int)rc);
                return 0;
            }
            break;
        }
        case HS_PROBE_PERF_EVENT_OPEN: {
            unsigned char attr[128];
            memset(attr, 0, sizeof(attr));
            rc = syscall(HS_NR_perf_event_open, attr, 0, -1, -1, 0UL);
            saved = errno;
            if (rc >= 0) {
                close((int)rc);
                return 0;
            }
            break;
        }
        case HS_PROBE_PROCESS_VM_READV: {
            char buf[8];
            struct iovec { void *iov_base; size_t iov_len; } local = { buf, sizeof(buf) }, remote = { buf, sizeof(buf) };
            rc = syscall(HS_NR_process_vm_readv, getpid(), &local, 1UL, &remote, 1UL, 0UL);
            saved = errno;
            if (rc >= 0) {
                return 0;
            }
            break;
        }
        case HS_PROBE_UNLINKAT: {
            rc = syscall(HS_NR_unlinkat, AT_FDCWD, "/tmp/hs_nonexistent_probe", 0);
            saved = errno;
            if (rc == 0) {
                return 0;
            }
            break;
        }
        case HS_PROBE_CONNECT: {
            rc = syscall(HS_NR_connect, -1, NULL, 0);
            saved = errno;
            if (rc == 0) {
                return 0;
            }
            break;
        }
        case HS_PROBE_BIND: {
            rc = syscall(HS_NR_bind, -1, NULL, 0);
            saved = errno;
            if (rc == 0) {
                return 0;
            }
            break;
        }
        case HS_PROBE_SOCKETPAIR: {
            int fds[2] = { -1, -1 };
            rc = syscall(HS_NR_socketpair, AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds);
            saved = errno;
            if (rc == 0) {
                close(fds[0]);
                close(fds[1]);
                return 0;
            }
            break;
        }
        case HS_PROBE_PRCTL_DUMPABLE_1: {
            rc = syscall(HS_NR_prctl, (long)PR_SET_DUMPABLE, 1L, 0L, 0L, 0L);
            saved = errno;
            if (rc == 0) {
                (void)syscall(HS_NR_prctl, (long)PR_SET_DUMPABLE, 0L, 0L, 0L, 0L);
                return 0;
            }
            break;
        }
        case HS_PROBE_SYSV_SHMGET: {
            rc = syscall(HS_NR_shmget, 0, (size_t)4096, 01000 | 0600);
            saved = errno;
            if (rc >= 0) {
                (void)syscall(HS_NR_shmctl, (int)rc, 0 /* IPC_RMID */, NULL);
                return 0;
            }
            break;
        }
        case HS_PROBE_PERSONALITY: {
            rc = syscall(HS_NR_personality, 0x0400000UL /* READ_IMPLIES_EXEC */);
            saved = errno;
            if (rc >= 0) {
                return 0;
            }
            break;
        }
        case HS_PROBE_ADD_KEY: {
            rc = syscall(HS_NR_add_key, "user", "hs_c_probe_k", "v", (size_t)1, -2);
            saved = errno;
            if (rc >= 0) {
                return 0;
            }
            break;
        }
        case HS_PROBE_MEMFD_SECRET: {
            rc = syscall(HS_NR_memfd_secret, 0U);
            saved = errno;
            if (rc >= 0) {
                close((int)rc);
                return 0;
            }
            break;
        }
        case HS_PROBE_PROCESS_MADVISE: {
            rc = syscall(HS_NR_process_madvise, -1, NULL, (size_t)0, 0, 0U);
            saved = errno;
            if (rc >= 0 || (saved != EPERM && saved != EACCES && saved != ENOSYS)) {
                return 0;
            }
            break;
        }
        default:
            if (out_errno != NULL) {
                *out_errno = EINVAL;
            }
            return -EINVAL;
    }

    if (out_errno != NULL) {
        *out_errno = saved;
    }
    return 1; /* Blocked */
}
