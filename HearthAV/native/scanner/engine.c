// SPDX-License-Identifier: GPL-2.0-only
// One libclamav worker. The supervisor supplies only open, read-only file
// descriptors on a private SOCK_SEQPACKET pair. No listening socket or shell.
#define _GNU_SOURCE
#include <clamav.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/landlock.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <stddef.h>
#include <sys/resource.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#define MB (1024LL * 1024)
#define CHANNEL STDIN_FILENO

static void fail(const char *message) {
    dprintf(STDERR_FILENO, "HearthAV worker: %s\n", message);
    exit(2);
}
static void check(cl_error_t err) {
    if (err != CL_SUCCESS) fail(cl_strerror(err));
}

// Install before libclamav initialization, even for manual scans. Only the
// supervisor's pre-opened SOCK_SEQPACKET channel is needed. Inherit stricter limits.
static void ceiling(int resource, rlim_t limit) {
    struct rlimit pair;
    if (getrlimit(resource, &pair)) fail("read process limit");
    if (pair.rlim_cur > limit) pair.rlim_cur = limit;
    pair.rlim_max = pair.rlim_cur;
    if (setrlimit(resource, &pair)) fail("apply process limit");
}

#if defined(__x86_64__) && !defined(__ILP32__)
#define ABI AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define ABI AUDIT_ARCH_AARCH64
#elif defined(__riscv) && __riscv_xlen == 64
#define ABI AUDIT_ARCH_RISCV64
#elif defined(__powerpc64__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define ABI AUDIT_ARCH_PPC64LE
#else
#error Unsupported seccomp architecture
#endif
#define DENY(name) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, SYS_##name, 0, 1), \
    BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_ERRNO | EPERM)

static void isolate(void) {
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, ABI, 1, 0),
        BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(struct seccomp_data, nr)),
#ifdef __x86_64__
        BPF_JUMP(BPF_JMP|BPF_JGE|BPF_K, 0x40000000, 0, 1),
        BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_KILL_PROCESS),
#endif
#ifdef SYS_socketcall
        DENY(socketcall),
#endif
        DENY(socket), DENY(socketpair), DENY(connect), DENY(bind), DENY(listen),
        DENY(accept), DENY(accept4), DENY(io_uring_setup), DENY(io_uring_enter),
        DENY(io_uring_register), DENY(execve), DENY(execveat), DENY(ptrace),
        DENY(process_vm_readv), DENY(process_vm_writev), DENY(pidfd_getfd),
        DENY(pidfd_send_signal), DENY(kill), DENY(bpf), DENY(unshare), DENY(setns),
        DENY(clone), DENY(clone3), DENY(userfaultfd), DENY(memfd_create),
        DENY(keyctl), DENY(add_key), DENY(request_key), DENY(tkill), DENY(tgkill),
#ifdef SYS_fork
        DENY(fork),
#endif
#ifdef SYS_vfork
        DENY(vfork),
#endif
        BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_ALLOW)
    };
    struct sock_fprog filter = {.len = sizeof code / sizeof code[0], .filter = code};
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &filter))
        fail("seccomp filter unavailable");
    if (socket(AF_INET, SOCK_STREAM, 0) != -1 || (errno != EPERM && errno != EAFNOSUPPORT))
        fail("socket restriction self-check");
}

// Stack a default-deny filter before reading any scan input. The initial
// architecture and x32 checks remain in effect. No more changes to the sandbox.
// Enforce W^X by denying PROT_EXEC on mmap and mprotect.
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define ARG_LO(n) (offsetof(struct seccomp_data, args[n]) + 4)
#else
#define ARG_LO(n) (offsetof(struct seccomp_data, args[n]))
#endif
#define ALLOW(name) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, SYS_##name, 0, 1), \
    BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_ALLOW)
static void scan_filter(void) {
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(struct seccomp_data, nr)),
        ALLOW(read), ALLOW(write), ALLOW(readv), ALLOW(writev), ALLOW(recvmsg),
        ALLOW(pread64), ALLOW(pwrite64), ALLOW(lseek), ALLOW(close), ALLOW(fcntl),
#if defined(__powerpc64__) && defined(SYS__llseek)
        // PowerPC glibc uses this ABI for the same lseek(2) operation
        // when libclamav rewinds a temporary archive member.
        ALLOW(_llseek),
#endif
        ALLOW(dup), ALLOW(dup3), ALLOW(fstat), ALLOW(newfstatat), ALLOW(statx),
        ALLOW(openat), ALLOW(getdents64), ALLOW(ftruncate), ALLOW(mkdirat),
        ALLOW(unlinkat), ALLOW(renameat2), ALLOW(readlinkat), ALLOW(faccessat),
        ALLOW(fsync), ALLOW(fdatasync), ALLOW(fstatfs), ALLOW(getcwd),
#ifdef SYS_open
        ALLOW(open), ALLOW(stat), ALLOW(lstat), ALLOW(access), ALLOW(readlink),
        ALLOW(unlink), ALLOW(rmdir), ALLOW(mkdir), ALLOW(rename), ALLOW(dup2),
#endif
#ifdef SYS_renameat
        ALLOW(renameat),
#endif
        ALLOW(brk), ALLOW(munmap), ALLOW(mremap),
        ALLOW(madvise), ALLOW(futex), ALLOW(sched_yield), ALLOW(getrandom),
        ALLOW(clock_gettime), ALLOW(gettimeofday), ALLOW(clock_nanosleep),
        ALLOW(getpid), ALLOW(gettid), ALLOW(getuid), ALLOW(geteuid),
        ALLOW(getgid), ALLOW(getegid), ALLOW(getrusage), ALLOW(times),
        ALLOW(rt_sigreturn), ALLOW(rt_sigaction), ALLOW(rt_sigprocmask),
        ALLOW(restart_syscall), ALLOW(exit), ALLOW(exit_group),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, SYS_mmap, 1, 0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, SYS_mprotect, 0, 3),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS, ARG_LO(2)),
        BPF_JUMP(BPF_JMP|BPF_JSET|BPF_K, PROT_EXEC, 1, 0),
        BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_ERRNO | EPERM)
    };
    struct sock_fprog filter = {.len = sizeof code / sizeof code[0], .filter = code};
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &filter) ||
        prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != -1 || errno != EPERM)
        fail("scan filter self-check");
    // musl maps EPERM to ENOMEM for this anonymous mmap. Check the
    // kernel result directly so only the intended filter denial passes.
    long wx_probe = syscall(SYS_mmap, NULL, 4096UL, PROT_READ | PROT_EXEC,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1L, 0L);
    if (wx_probe != -1 || errno != EPERM)
        fail("W^X seccomp self-check");
}

// Use the stable UAPI layout even when building against older headers.
// Unknown rights stay zero. Support Landlock ABI 1+ (including Linux 5.15/6.1 LTS)
// by masking handled_access_fs and allowed_access to the flags supported by the
// running kernel ABI.
static int restrict_files(const char *dir) {
    int abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 1) fail("Landlock ABI 1 or later required");
    struct ll_ruleset { uint64_t fs, net, scoped; } rules = {
        .fs = (1ULL << 13) - 1, // ABI 1 baseline (EXECUTE through MAKE_SYM)
        .net = abi >= 4 ? 3 : 0, // TCP bind and connect
        .scoped = abi >= 6 ? 3 : 0 // abstract UNIX sockets and signals
    };
    if (abi >= 2) rules.fs |= 1ULL << 13; // REFER (ABI 2)
    if (abi >= 3) rules.fs |= 1ULL << 14; // TRUNCATE (ABI 3)
    if (abi >= 5) rules.fs |= 1ULL << 15; // IOCTL_DEV (ABI 5)
    if (abi >= 9) rules.fs |= 1ULL << 16; // RESOLVE_UNIX (ABI 9)
    if (abi >= 10) rules.net |= 3ULL << 2; // UDP bind and connect/send (ABI 10)
    size_t rules_size = abi < 4 ? sizeof(rules.fs)
                      : abi < 6 ? offsetof(struct ll_ruleset, scoped)
                      : sizeof(rules);
    int set = syscall(SYS_landlock_create_ruleset, &rules, rules_size, 0);
    if (set == -1) fail("cannot create Landlock ruleset");
    int tmp = open(dir, O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (tmp == -1) fail("cannot open work directory");
    uint64_t allowed = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR |
        LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_REMOVE_DIR |
        LANDLOCK_ACCESS_FS_WRITE_FILE | (1ULL << 14);
    struct landlock_path_beneath_attr allow = {
        .parent_fd = tmp,
        .allowed_access = allowed & rules.fs
    };
    if (syscall(SYS_landlock_add_rule, set, LANDLOCK_RULE_PATH_BENEATH, &allow, 0) ||
        syscall(SYS_landlock_restrict_self, set, 0)) fail("cannot apply Landlock rules");
    close(tmp);
    close(set);
    int probe = open("/etc/passwd", O_RDONLY | O_CLOEXEC);
    if (probe != -1 || errno != EACCES) fail("filesystem restriction failed self-check");
    return abi;
}

static int next_file(int channel) {
    char marker;
    struct iovec iov = { &marker, 1 };
    union { struct cmsghdr align; char data[CMSG_SPACE(sizeof(int))]; } control;
    struct msghdr msg = {
        .msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = control.data, .msg_controllen = sizeof(control.data)
    };
    ssize_t n;
    do { n = recvmsg(channel, &msg, MSG_CMSG_CLOEXEC); } while (n < 0 && errno == EINTR);
    if (n == 0) return -1;
    if (n != 1 || marker != 'S' || (msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC))) fail("bad request");
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    if (!c || c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS ||
        c->cmsg_len != CMSG_LEN(sizeof(int))) fail("missing file descriptor");
    int fd;
    memcpy(&fd, CMSG_DATA(c), sizeof(fd));
    struct stat info;
    if (fstat(fd, &info) || !S_ISREG(info.st_mode) ||
        (fcntl(fd, F_GETFL) & O_ACCMODE) != O_RDONLY) fail("invalid scan target");
    return fd;
}

static void reply(int channel, const char *text) {
    size_t total = strlen(text), sent = 0;
    while (sent < total) {
        ssize_t n;
        do { n = write(channel, text + sent, total - sent); } while (n < 0 && errno == EINTR);
        if (n <= 0) fail(n < 0 ? strerror(errno) : "short write");
        sent += (size_t)n;
    }
}

struct daily_database { const char *type; int found; };

#if CLAMAV_VERSION_NUM >= 0x010500
// Keep member bytes, names and parser state inside the sandbox. This callback
// cannot stop a scan, suppress a signature, or create an actionable verdict.
struct review {
    size_t layers, bytes;
    const char *signal;
    int partial;
};
#if defined(HEARTH_OFFLINE)
enum { LAYER_LIMIT = 8192, PREFIX = 65536, TOTAL = 64 * 1024 * 1024 };
#else
enum { LAYER_LIMIT = 256, PREFIX = 65536, TOTAL = 4 * 1024 * 1024 };
#endif
static cl_error_t inspect_layer(cl_scan_layer_t *layer, void *context) {
    struct review *r = context;
    if (!r || r->signal || r->partial) return CL_SUCCESS;
    uint32_t depth;
    if (cl_scan_layer_get_recursion_level(layer, &depth) != CL_SUCCESS) {
        r->partial = 1;
        return CL_SUCCESS;
    }
    if (!depth) return CL_SUCCESS;
    cl_fmap_t *map = NULL;
    size_t size, got;
    const uint8_t *data = NULL;
    if (++r->layers > LAYER_LIMIT || r->bytes >= TOTAL ||
        cl_scan_layer_get_fmap(layer, &map) != CL_SUCCESS || !map ||
        cl_fmap_get_size(map, &size) != CL_SUCCESS) {
        r->partial = 1;
        return CL_SUCCESS;
    }
    if (!size) return CL_SUCCESS; // a zero-length request would map the rest
    size_t length = size < PREFIX ? size : PREFIX;
    if (length > TOTAL - r->bytes) {
        length = TOTAL - r->bytes;
        r->partial = 1;
    }
    r->bytes += length;
    if (cl_fmap_get_data(map, 0, length, &data, &got) != CL_SUCCESS ||
        !data || got != length) {
        r->partial = 1;
        return CL_SUCCESS;
    }
    // Isolated NULs are separators. Skip mostly binary samples and never
    // combine indicators across separate members.
    size_t controls = 0;
    _Thread_local static char sample[PREFIX+1];
    for (size_t i = 0; i < length; i++) {
        unsigned char c = data[i];
        if (c < ' ' && c != '\t' && c != '\r' && c != '\n') {
            if (++controls > 1 + length / 16) return CL_SUCCESS;
            c = ' ';
        }
        sample[i] = c >= 'A' && c <= 'Z' ? c + ('a'-'A') : c;
    }
    sample[length] = 0;
    if ((strstr(sample, "key4.db") || strstr(sample, ".aws/credentials") ||
         strstr(sample, ".ssh/id_") || strstr(sample, "cookies.sqlite") ||
         strstr(sample, ".git-credentials") || strstr(sample, "logins.json")) &&
        (strstr(sample, "requests.post(") || strstr(sample, "requests.put(") ||
         strstr(sample, ".sendall(") || strstr(sample, ".upload_file(") ||
         strstr(sample, "curl ") || strstr(sample, "wget ") ||
         strstr(sample, "urllib") || strstr(sample, "httpx") ||
         strstr(sample, "discord.com/api/webhooks") || strstr(sample, "api.telegram.org")))
        r->signal = "LAYER STORES";
    else if ((strstr(sample, "os.walk(") || strstr(sample, ".rglob(")) &&
             (strstr(sample, ".encrypt(") || strstr(sample, "encryptor(")) &&
             (strstr(sample, ".unlink(") || strstr(sample, "os.remove(")))
        r->signal = "LAYER CHANGES";
    return CL_SUCCESS;
}

// Pattern confirmation is limited to a single raw target. The PE parser
// supplies the target type, but an additional scan layer disqualifies the result.
static cl_error_t pattern_layer(cl_scan_layer_t *layer, void *context) {
    struct review *r = context;
    uint32_t depth;
    if (r && (++r->layers != 1 ||
              cl_scan_layer_get_recursion_level(layer, &depth) != CL_SUCCESS || depth))
        r->partial = 1;
    return CL_SUCCESS;
}

static const char *scan_result(char *buf, size_t size, int pattern,
                               cl_error_t result, cl_verdict_t verdict,
                               const char *alert, const struct review *review) {
    // Some 1.5 releases return CL_VIRUS alongside an explicit strong verdict.
    // The status alone can also indicate a scan limit. Never upgrade a verdict.
    if (result == CL_VIRUS &&
        (verdict == CL_VERDICT_STRONG_INDICATOR || verdict == CL_VERDICT_POTENTIALLY_UNWANTED))
        result = CL_SUCCESS;
    if (pattern && (review->partial || review->layers != 1 || result != CL_SUCCESS))
        return "ERR Incomplete or layered pattern scan";
    if (verdict == CL_VERDICT_STRONG_INDICATOR || verdict == CL_VERDICT_POTENTIALLY_UNWANTED) {
        if (alert && !*alert) alert = NULL;
        snprintf(buf, size, "%s %.450s%s%.200s",
            result == CL_SUCCESS && verdict == CL_VERDICT_STRONG_INDICATOR && alert ? "HIT" : "REVIEW",
            alert ? alert : "Unknown indicator",
            result ? " / incomplete: " : "", result ? cl_strerror(result) : "");
        return buf;
    }
    if (result != CL_SUCCESS) {
        snprintf(buf, size, "ERR %.500s", cl_strerror(result));
        return buf;
    }
    if (verdict == CL_VERDICT_NOTHING_FOUND || verdict == CL_VERDICT_TRUSTED)
        return review->signal ? review->signal : review->partial ? "LAYER PARTIAL" : "OK";
    return "ERR Unknown verdict";
}

// Load the signed daily archive itself. Retain one official signature family and
// false-positive controls. The supervisor checks the exact table entry.
static int daily_filter(const char *type, const char *name, unsigned int custom, void *context) {
    (void)name;
    struct daily_database *selected = context;
    if (custom || !type) return 1;
    if (!strcmp(type, selected->type)) {
        selected->found = 1;
        return 0;
    }
    return strcmp(type, "fp") && strcmp(type, "sfp");
}
#endif

static void scan_files(int channel, const struct cl_engine *engine, int daily, int pattern);

// One extra caller of the same compiled engine, with a dedicated socket.
// The supervisor owns both peers. Only the full background scan uses this.
struct live_channel {
    int socket, abi;
    const char *dir;
    const struct cl_engine *engine;
    pthread_barrier_t ready;
};

static void rendezvous(struct live_channel *live) {
    int result = pthread_barrier_wait(&live->ready);
    if (result && result != PTHREAD_BARRIER_SERIAL_THREAD) fail("worker synchronization");
}

static void *live_scans(void *arg) {
    struct live_channel *live = arg;
    // Both mechanisms apply to the calling thread. Finish every restriction
    // and its self-check before the main thread even starts loading the DB.
    isolate();
    live->abi = restrict_files(live->dir);
    scan_filter();
    rendezvous(live);
    rendezvous(live);  // compile complete, both threads confined
    scan_files(live->socket, live->engine, 0, 0);
    return NULL;
}

static int live_fd(const char *number) {
    char *end;
    long fd = strtol(number, &end, 10);
    int type;
    socklen_t length = sizeof(type);
    struct stat primary, extra;
    if (*end || fd <= STDERR_FILENO || fd > INT_MAX ||
        getsockopt((int)fd, SOL_SOCKET, SO_TYPE, &type, &length) || type != SOCK_SEQPACKET ||
        getsockopt((int)fd, SOL_SOCKET, SO_DOMAIN, &type, &length) || type != AF_UNIX ||
        fstat(CHANNEL, &primary) || fstat((int)fd, &extra) ||
        (primary.st_dev == extra.st_dev && primary.st_ino == extra.st_ino))
        fail("invalid monitor channel");
    return (int)fd;
}

int main(int argc, char **argv) {
    if (argc == 2 && geteuid() && strcmp(argv[1], "--database-directory") == 0) {
        puts(cl_retdbdir());
        return 0;
    }
    int pattern = argc == 3 && !strcmp(argv[2], "--daily-pattern");
    int daily = pattern || (argc == 3 && !strcmp(argv[2], "--daily-hash"));
    int community = argc == 3 && !strcmp(argv[2], "--allow-community-db");
    int monitor = argc == 4 && !strcmp(argv[2], "--monitor");
    if ((argc != 2 && !daily && !community && !monitor) || geteuid() == 0)
        fail("run via hearthav as a desktop user");
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) fail("no_new_privs");
    umask(0077);
    ceiling(RLIMIT_CORE, 0);
    ceiling(RLIMIT_AS, 3072*MB);
    struct live_channel live = {.dir = argv[1]};
    pthread_t thread;
    if (monitor) {
        live.socket = live_fd(argv[3]);
        // No thread creation is permitted after the first filter. If the
        // system cannot provide a thread, run the ordinary serial worker.
        if (pthread_barrier_init(&live.ready, NULL, 2) || pthread_create(&thread, NULL, live_scans, &live)) {
            close(live.socket);
            monitor = 0;
        }
    }
    isolate();
    if (monitor) rendezvous(&live);
    check(cl_init(CL_INIT_DEFAULT));
    struct cl_engine *engine = cl_engine_new();
    if (!engine) fail("no engine");
    check(cl_engine_set_str(engine, CL_ENGINE_TMPDIR, argv[1]));
    check(cl_engine_set_num(engine, CL_ENGINE_MAX_FILESIZE, 256 * MB));
    check(cl_engine_set_num(engine, CL_ENGINE_MAX_SCANSIZE, 768 * MB));
    check(cl_engine_set_num(engine, CL_ENGINE_MAX_RECURSION, 25));
    check(cl_engine_set_num(engine, CL_ENGINE_MAX_FILES, 20000));
#if defined(HEARTH_OFFLINE)
    check(cl_engine_set_num(engine, CL_ENGINE_MAX_SCANTIME, 180000));
#else
    check(cl_engine_set_num(engine, CL_ENGINE_MAX_SCANTIME, 60000));
#endif
    struct daily_database selected = {pattern ? "ndb" : "hsb", 0};
    const char *database = cl_retdbdir();
#if CLAMAV_VERSION_NUM >= 0x010500
    // The library's clean-cache knows nothing about our advisory signals.
    check(cl_engine_set_num(engine, CL_ENGINE_DISABLE_CACHE, 1));
    if (daily) {
        if (strcmp(database, "/var/lib/clamav")) fail("unsupported database location");
        struct stat cld_stat, cvd_stat;
        const char *cld = "/var/lib/clamav/daily.cld", *cvd = "/var/lib/clamav/daily.cvd";
        int have_cld = lstat(cld, &cld_stat) == 0;
        if (!have_cld && errno != ENOENT) fail("daily.cld unavailable");
        int have_cvd = lstat(cvd, &cvd_stat) == 0;
        if ((!have_cvd && errno != ENOENT) || have_cld == have_cvd ||
            !S_ISREG(have_cld ? cld_stat.st_mode : cvd_stat.st_mode))
            fail("missing or ambiguous daily archive");
        database = have_cld ? cld : cvd;
        cl_engine_set_clcb_sigload(engine, daily_filter, &selected);
        if (pattern) cl_engine_set_scan_callback(engine, pattern_layer, CL_SCAN_CALLBACK_PRE_SCAN);
    } else {
        cl_engine_set_scan_callback(engine, inspect_layer, CL_SCAN_CALLBACK_PRE_SCAN);
    }
#else
    if (daily) fail("daily rescan unavailable");
#endif
    unsigned int sigs = 0;
    unsigned int db_opts = CL_DB_STDOPT | (community ? CL_DB_PUA : CL_DB_OFFICIAL_ONLY);
    check(cl_load(database, engine, &sigs, db_opts));
    if (daily && !selected.found) fail("no selected official signatures");
    check(cl_engine_compile(engine));
    long long version = cl_engine_get_num(engine, CL_ENGINE_DB_VERSION, NULL);
    long long timestamp = cl_engine_get_num(engine, CL_ENGINE_DB_TIME, NULL);
    if (!sigs || version <= 0 || timestamp <= 0) fail("incomplete ClamAV database");
    int abi = restrict_files(argv[1]);
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) fail("PR_SET_DUMPABLE");
    struct rlimit fsz_lim = { .rlim_cur = 256 * MB, .rlim_max = 256 * MB };
    if (setrlimit(RLIMIT_FSIZE, &fsz_lim) != 0) fail("RLIMIT_FSIZE");
    scan_filter();
    if (monitor) {
        if (live.abi != abi) fail("inconsistent Landlock versions");
        live.engine = engine;
        rendezvous(&live);
    }
    char buf[768];
    if (daily)
        snprintf(buf, sizeof(buf), "%s %s %u %lld %lld %d %u", pattern ? "READY-NDB" : "READY-HSB",
                 cl_retver(), sigs, version, timestamp, abi, cl_retflevel());
    else
        snprintf(buf, sizeof(buf), "%s %s %u %lld %lld %d", monitor ? "READY-LIVE" : "READY",
                 cl_retver(), sigs, version, timestamp, abi);
    reply(CHANNEL, buf);
    scan_files(CHANNEL, engine, daily, pattern);
    if (monitor) {
        if (pthread_join(thread, NULL)) fail("monitor channel shutdown");
        pthread_barrier_destroy(&live.ready);
        close(live.socket);
    }
    cl_engine_free(engine);
    return 0;
}

static void scan_files(int channel, const struct cl_engine *engine, int daily, int pattern) {
    char buf[768];
#if CLAMAV_VERSION_NUM < 0x010500
    (void)pattern;
#endif
    for (;;) {
        int fd = next_file(channel);
        if (fd < 0) break;
        struct cl_scan_options opts = {
            .general = CL_SCAN_GENERAL_HEURISTICS,
            .parse = ~0U,
            .heuristic = CL_SCAN_HEURISTIC_EXCEEDS_MAX | CL_SCAN_HEURISTIC_ENCRYPTED_ARCHIVE |
                CL_SCAN_HEURISTIC_ENCRYPTED_DOC | CL_SCAN_HEURISTIC_MACROS |
                CL_SCAN_HEURISTIC_PHISHING_CLOAK | CL_SCAN_HEURISTIC_PARTITION_INTXN
        };
        // No nested or normalized matches can stand in for an exact raw file.
        if (daily) memset(&opts, 0, sizeof(opts));
#if CLAMAV_VERSION_NUM >= 0x010500
        if (pattern) opts.parse = CL_SCAN_PARSE_PE;
        cl_verdict_t verdict = CL_VERDICT_NOTHING_FOUND;
        struct review review = {0};
        const char *alert = NULL;
        uint64_t scanned = 0;
        cl_error_t result = cl_scandesc_ex(fd, NULL, &verdict, &alert, &scanned,
                                            engine, &opts, &review, NULL, NULL, NULL, NULL, NULL);
        close(fd);
        reply(channel, scan_result(buf, sizeof(buf), pattern, result, verdict, alert, &review));
#elif CLAMAV_VERSION_NUM >= 0x010400
        // The LTS API has no independent verdict classification.
        const char *alert = NULL;
        unsigned long int scanned = 0;
        cl_error_t result = cl_scandesc(fd, NULL, &alert, &scanned, engine, &opts);
        close(fd);
        if (result == CL_VIRUS && alert) {
            snprintf(buf, sizeof(buf), "HIT %.450s", alert);
            reply(channel, buf);
        } else if (result == CL_SUCCESS) {
            reply(channel, "OK");
        } else {
            reply(channel, "ERR Incomplete LTS scan");
        }
#else
#error HearthAV requires a supported ClamAV 1.4 or later release
#endif
    }
}
