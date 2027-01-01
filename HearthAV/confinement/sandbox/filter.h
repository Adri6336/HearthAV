// SPDX-License-Identifier: GPL-2.0-only
// Only little-endian 64-bit ABIs with clone flags as the first argument.
#if defined(__x86_64__) && !defined(__ILP32__)
#define ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__) && !defined(__ILP32__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#define ARCH AUDIT_ARCH_AARCH64
#elif defined(__riscv) && __riscv_xlen == 64 && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#define ARCH AUDIT_ARCH_RISCV64
#elif defined(__powerpc64__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#define ARCH AUDIT_ARCH_PPC64LE
#else
#error Unsupported sandbox seccomp architecture
#endif

#define LOAD(field) BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(struct seccomp_data, field))
#define IF_EQ(value, skip) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, value, 0, skip)
#define RETURN(code) BPF_STMT(BPF_RET|BPF_K, code)
#define ALLOW(name) IF_EQ(SYS_##name, 1), RETURN(SECCOMP_RET_ALLOW)
// All tested arguments below have 32-bit kernel types.
#define OPTION(name, arg, value) IF_EQ(SYS_##name, 4), LOAD(args[arg]), \
    IF_EQ(value, 1), RETURN(SECCOMP_RET_ALLOW), LOAD(nr)
#define THREAD_FLAGS (CSIGNAL | CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | \
    CLONE_PIDFD | CLONE_VFORK | CLONE_THREAD | CLONE_SYSVSEM | CLONE_SETTLS | \
    CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID)

static void restrict_calls(int landlock_abi) {
    struct sock_filter code[] = {
        LOAD(arch),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, ARCH, 1, 0),
        RETURN(SECCOMP_RET_KILL_PROCESS),
        LOAD(nr),
        // Filesystem contents are additionally constrained by Landlock.
        // Path-based ownership, permission, timestamp and xattr changes are
        // deliberately absent. Landlock alone would not confine these.
        ALLOW(read), ALLOW(write), ALLOW(pread64), ALLOW(pwrite64),
        ALLOW(readv), ALLOW(writev), ALLOW(preadv), ALLOW(pwritev),
        ALLOW(close), ALLOW(close_range), ALLOW(lseek), ALLOW(fstat),
        ALLOW(newfstatat), ALLOW(statx), ALLOW(fstatfs), ALLOW(statfs),
        ALLOW(openat), ALLOW(openat2), ALLOW(getdents64), ALLOW(readlinkat),
        ALLOW(faccessat), ALLOW(faccessat2), ALLOW(dup), ALLOW(dup3),
        ALLOW(fsync), ALLOW(fdatasync), ALLOW(ftruncate),
        // Landlock only confines path-based truncate starting at ABI 3.
        IF_EQ(SYS_truncate, 1),
        RETURN(landlock_abi >= 3 ? SECCOMP_RET_ALLOW : (SECCOMP_RET_ERRNO | EPERM)),
        ALLOW(fchmod), // only on actual open descriptors, never O_PATH
        ALLOW(mkdirat), ALLOW(unlinkat), ALLOW(renameat2), ALLOW(linkat),
        ALLOW(symlinkat), ALLOW(flock), ALLOW(umask), ALLOW(chdir), ALLOW(fchdir),
        ALLOW(getcwd), ALLOW(copy_file_range), ALLOW(sendfile),
#ifdef SYS_open
        ALLOW(open), ALLOW(creat), ALLOW(stat), ALLOW(lstat), ALLOW(access),
        ALLOW(dup2), ALLOW(readlink), ALLOW(link), ALLOW(symlink), ALLOW(mkdir),
        ALLOW(rmdir), ALLOW(unlink), ALLOW(rename), ALLOW(pipe),
#endif
#ifdef SYS_renameat
        ALLOW(renameat),
#endif
        ALLOW(brk), ALLOW(mmap), ALLOW(munmap), ALLOW(mremap), ALLOW(mprotect),
        ALLOW(madvise), ALLOW(membarrier), ALLOW(futex), ALLOW(set_tid_address),
        ALLOW(set_robust_list), ALLOW(rseq), ALLOW(sched_yield), ALLOW(sched_getaffinity),
#ifdef SYS_arch_prctl
        ALLOW(arch_prctl),
#endif
        ALLOW(uname), ALLOW(sysinfo), ALLOW(getrandom), ALLOW(getpid), ALLOW(getppid),
        ALLOW(gettid), ALLOW(getuid), ALLOW(geteuid), ALLOW(getgid), ALLOW(getegid),
        ALLOW(getgroups), ALLOW(getresuid), ALLOW(getresgid), ALLOW(getrusage),
        ALLOW(getpgid), ALLOW(getsid), ALLOW(times), ALLOW(clock_gettime),
        ALLOW(clock_getres), ALLOW(clock_nanosleep), ALLOW(gettimeofday), ALLOW(nanosleep),
        ALLOW(rt_sigaction), ALLOW(rt_sigprocmask), ALLOW(rt_sigreturn), ALLOW(rt_sigsuspend),
        ALLOW(rt_sigpending), ALLOW(rt_sigtimedwait), ALLOW(sigaltstack), ALLOW(restart_syscall),
        ALLOW(pipe2), ALLOW(eventfd2), ALLOW(epoll_create1), ALLOW(epoll_ctl),
        ALLOW(epoll_pwait), ALLOW(ppoll), ALLOW(pselect6), ALLOW(timerfd_create),
        ALLOW(timerfd_gettime), ALLOW(timerfd_settime),
#ifdef SYS_poll
        ALLOW(poll), ALLOW(select), ALLOW(epoll_create), ALLOW(epoll_wait),
#endif
#ifdef SYS_getrlimit
        ALLOW(getrlimit),
#endif
#ifdef SYS_time
        ALLOW(time),
#endif
#ifdef SYS_getpgrp
        ALLOW(getpgrp),
#endif
        ALLOW(execve), ALLOW(wait4), ALLOW(waitid), ALLOW(exit), ALLOW(exit_group),
#ifdef SYS_fork
        ALLOW(fork), ALLOW(vfork),
#endif
        // Let libc fall back to inspectable clone flags for threads and tools.
        IF_EQ(SYS_clone3, 1), RETURN(SECCOMP_RET_ERRNO | ENOSYS),
        IF_EQ(SYS_clone, 6),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(struct seccomp_data, args[0]) + 4),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, 0, 1, 0),
        RETURN(SECCOMP_RET_ERRNO | EPERM),
        LOAD(args[0]),
        BPF_JUMP(BPF_JMP|BPF_JSET|BPF_K, (uint32_t)~THREAD_FLAGS, 1, 0),
        RETURN(SECCOMP_RET_ALLOW),
        LOAD(nr),
        OPTION(prlimit64, 0, 0),
        OPTION(prctl, 0, PR_SET_NAME), OPTION(prctl, 0, PR_GET_NAME),
        OPTION(prctl, 0, PR_GET_NO_NEW_PRIVS), OPTION(prctl, 0, PR_GET_SECCOMP),
        OPTION(fcntl, 1, F_GETFD), OPTION(fcntl, 1, F_SETFD),
        OPTION(fcntl, 1, F_GETFL), OPTION(fcntl, 1, F_SETFL),
        OPTION(fcntl, 1, F_DUPFD), OPTION(fcntl, 1, F_DUPFD_CLOEXEC),
        OPTION(fcntl, 1, F_GETLK), OPTION(fcntl, 1, F_SETLK), OPTION(fcntl, 1, F_SETLKW),
        IF_EQ(SYS_ioctl, 1), RETURN(SECCOMP_RET_ERRNO | ENOTTY),
        // Includes other syscall ABIs, sockets, IPC, signals to peers, pidfds,
        // process_vm_*, io_uring, ptrace, BPF, keyrings, namespaces and mounts.
        RETURN(SECCOMP_RET_ERRNO | EPERM)
    };
    struct sock_fprog program = {.len = sizeof(code) / sizeof(code[0]), .filter = code};
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program))
        fail("cannot apply seccomp");
    if (socket(AF_INET, SOCK_STREAM, 0) != -1 || errno != EPERM)
        fail("socket restriction self-check failed");
}
