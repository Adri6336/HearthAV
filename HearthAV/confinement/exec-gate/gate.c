// SPDX-License-Identifier: GPL-2.0-only
// Mount-wide direct execution policy. No content reads, subprocesses, IPC
// requests or logging on the permission path. Never mark ordinary opens.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/magic.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>
#include "../../native/shield/manager_root.h"

static int gate, links, manager, root;
static struct statx home;
static unsigned long long denied, allowed, unknown, overflow;

// A pathname rule for all literal account directories. Never resolve an
// account, follow a link or consult a desktop configuration during a request.
static const char *suffix(const char *path) {
    if (strncmp(path, "/home/", 6)) return NULL;
    const char *name = path + 6;
    if (!((*name >= 'a' && *name <= 'z') || *name == '_')) return NULL;
    size_t n = strspn(name, "abcdefghijklmnopqrstuvwxyz0123456789_-");
    return n <= 31 && (!name[n] || name[n] == '/') ? name+n : NULL;
}

static int blocked(const char *path) {
    const char *rest = suffix(path);
    return rest && !strncmp(rest, "/Downloads/", 11);
}

// A separate account mount or a nested Downloads mount cannot inherit our
// mark. Reject these visible layouts before starting, without opening homes.
static int incompatible(const char *mountpoint) {
    const char *rest = suffix(mountpoint);
    return rest && (!*rest || !strcmp(rest, "/Downloads") || blocked(mountpoint));
}

static int layout(FILE *file) {
    char line[16384];
    for (int i=0; i<4096; ++i) {
        if (!fgets(line, sizeof(line), file)) return feof(file) && !ferror(file) && i;
        if (!strchr(line, '\n')) return 0;
        // The fifth field is the mountpoint. Kernel whitespace escapes
        // cannot occur inside the literal ASCII components matched here.
        char *next = line;
        for (int j=0; j<4; ++j) {
            char *field = strsep(&next, " ");
            if (!field || !*field) return 0;
        }
        char *target = strsep(&next, " ");
        if (!target || *target != '/' || !next || incompatible(target)) return 0;
    }
    return 0;
}

// Only a short prefix is needed. readlinkat may truncate the tail without
// affecting any component used in this decision. Never print the bytes.
static ssize_t descriptor_path(int fd, char path[96]) {
    char number[24];
    int n = snprintf(number, sizeof(number), "%d", fd);
    if (n <= 0 || n >= (int)sizeof(number)) return -1;
    ssize_t size = readlinkat(links, number, path, 95);
    if (size <= 0 || path[0] != '/') return -1;
    path[size] = 0;
    return size;
}

static void answer(void) {
    struct fanotify_event_metadata batch[32];
    ssize_t n = read(gate, batch, sizeof(batch));
    if (n < 0 && (errno == EAGAIN || errno == EINTR)) return;
    if (n < 0 && (errno == ESTALE || errno == ENOENT || errno == EACCES || errno == EPERM)) {
        ++unknown;
        return;
    }
    // No optional information records requested. Any protocol error closes
    // the only group descriptor, releasing pending requests on the mount.
    if (n <= 0 || n % sizeof(*batch)) _exit(1);
    for (size_t i=0; i<(size_t)n/sizeof(*batch); ++i) {
        const struct fanotify_event_metadata *event = &batch[i];
        if (event->vers != FANOTIFY_METADATA_VERSION ||
            event->event_len != sizeof(*event) || event->metadata_len != sizeof(*event)) _exit(1);
        if (event->mask == FAN_Q_OVERFLOW && event->fd == FAN_NOFD) {
            ++overflow;
            continue;
        }
        if (event->fd < 0 || !(event->mask & FAN_OPEN_EXEC_PERM)) _exit(1);
        char path[96];
        int known = descriptor_path(event->fd, path) > 0;
        int deny = known && blocked(path);
        struct fanotify_response reply = {.fd=event->fd, .response=deny ? FAN_DENY : FAN_ALLOW};
        ssize_t rc;
        do rc = write(gate, &reply, sizeof(reply)); while (rc < 0 && errno == EINTR);
        int error = errno;
        close(event->fd);
        if (rc != sizeof(reply)) {
            if (rc < 0 && error == ENOENT) continue; // opener canceled
            _exit(1);
        }
        if (!known) ++unknown;
        if (deny) ++denied;
        else ++allowed;
    }
}

#define STAT_FLAGS (AT_SYMLINK_NOFOLLOW|AT_NO_AUTOMOUNT|AT_STATX_DONT_SYNC)
#define STAT_MASK (STATX_TYPE|STATX_MODE|STATX_UID|STATX_INO|STATX_MNT_ID)
static int same_home(void) {
    struct statx now;
    return !statx(root, "home", STAT_FLAGS, STAT_MASK, &now) &&
           (now.stx_mask & STAT_MASK) == STAT_MASK && S_ISDIR(now.stx_mode) &&
           !now.stx_uid && !(now.stx_mode & 0022) && now.stx_mnt_id == home.stx_mnt_id &&
           now.stx_ino == home.stx_ino;
}

static int setup_home(void) {
    root = openat(STDIN_FILENO, ".", O_PATH|O_CLOEXEC|O_DIRECTORY|O_NOFOLLOW);
    if (close(STDIN_FILENO)) return -1;
    struct stat info;
    if (root < 0 || fstat(root, &info) || info.st_uid || (info.st_mode & 0022)) return -1;
    int dir = openat(root, "home", O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    struct statfs fs;
    struct statvfs flags;
    if (dir < 0 || fstatfs(dir, &fs) || (fs.f_type != EXT4_SUPER_MAGIC &&
            fs.f_type != XFS_SUPER_MAGIC && fs.f_type != BTRFS_SUPER_MAGIC) ||
        fstatvfs(dir, &flags) || (flags.f_flag & ST_NOEXEC) ||
        statx(dir, "", AT_EMPTY_PATH, STAT_MASK, &home) ||
        (home.stx_mask & STAT_MASK) != STAT_MASK || !home.stx_mnt_id || !same_home()) return -1;
    links = open("/proc/self/fd", O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    char path[96];
    if (links < 0 || fstatfs(links, &fs) || fs.f_type != PROC_SUPER_MAGIC ||
        descriptor_path(dir, path) != 5 || strcmp(path, "/home")) return -1;
    FILE *mounts = fopen("/proc/1/mountinfo", "re");
    if (!mounts || !layout(mounts) || fclose(mounts)) return -1;
    return dir;
}

static void drop(void) {
    struct __user_cap_header_struct hdr = {.version=_LINUX_CAPABILITY_VERSION_3};
    struct __user_cap_data_struct caps[2] = {{0}};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_DUMPABLE, 0) ||
        prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) ||
        syscall(SYS_capset, &hdr, caps) || syscall(SYS_capget, &hdr, caps)) _exit(1);
    for (int i=0; i<2; ++i)
        if (caps[i].effective || caps[i].permitted || caps[i].inheritable) _exit(1);
}

// A default terminating SIGALRM is armed before marking. No other process
// inherits the permission descriptor. PID 1 also supervises with SIGKILL.
static const struct itimerval timer = {.it_value={.tv_sec=2}};
static void arm(void) {
    if (setitimer(ITIMER_REAL, &timer, NULL)) _exit(1);
}

#if defined(__x86_64__) && !defined(__ILP32__)
#define NATIVE_ABI AUDIT_ARCH_X86_64
#elif defined(__aarch64__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#define NATIVE_ABI AUDIT_ARCH_AARCH64
#elif defined(__riscv) && __riscv_xlen == 64 && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#define NATIVE_ABI AUDIT_ARCH_RISCV64
#elif defined(__powerpc64__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define NATIVE_ABI AUDIT_ARCH_PPC64LE
#else
#error Unsupported seccomp architecture
#endif
#define LOAD(field) BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,field))
#define REFUSE BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM)
#define ALLOW(call) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_##call,0,1), \
    BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
#define CHECK(call,word,value,match) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_##call,0,4), \
    BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args)+(word)*4), \
    BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(uint32_t)(value),match,1-(match)), REFUSE, LOAD(nr)
#define REQUIRE(call,arg,x) CHECK(call,(arg)*2,x,1)
#define PRESERVE(fd) CHECK(close,0,fd,0)
static void confine(void) {
    struct sock_filter rules[] = {
        LOAD(arch), BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,NATIVE_ABI,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS), LOAD(nr),
        REQUIRE(read,0,gate), ALLOW(read),
        REQUIRE(write,0,gate), ALLOW(write),
        REQUIRE(readlinkat,0,links), ALLOW(readlinkat),
        REQUIRE(statx,0,root), REQUIRE(statx,2,STAT_FLAGS), REQUIRE(statx,3,STAT_MASK), ALLOW(statx),
        REQUIRE(setitimer,0,ITIMER_REAL), REQUIRE(setitimer,1,(uintptr_t)&timer),
        CHECK(setitimer,3,(uintptr_t)&timer>>32,1), ALLOW(setitimer),
        REQUIRE(sendto,0,manager), REQUIRE(sendto,4,0), CHECK(sendto,9,0,1),
        REQUIRE(sendto,5,0), ALLOW(sendto),
        PRESERVE(gate), PRESERVE(links), PRESERVE(manager), PRESERVE(root), ALLOW(close),
#ifdef SYS_poll
        ALLOW(poll),
#endif
        ALLOW(ppoll), ALLOW(clock_gettime), ALLOW(restart_syscall),
        ALLOW(rt_sigreturn), ALLOW(exit), ALLOW(exit_group), REFUSE
    };
    struct sock_fprog filter = {.len=sizeof(rules)/sizeof(*rules), .filter=rules};
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &filter) ||
        syscall(SYS_getpid) != -1 || errno != EPERM ||
        read(links, NULL, 0) != -1 || errno != EPERM ||
        open("/", O_PATH) != -1 || errno != EPERM) _exit(1);
}

static void report(void) {
    char msg[192];
    int n = snprintf(msg, sizeof(msg), "READY=1\nWATCHDOG=1\n"
                     "STATUS=denied=%llu allowed=%llu unknown=%llu overflow=%llu",
                     denied, allowed, unknown, overflow);
    // Some glibc architectures implement send() with a separate syscall.
    if (n <= 0 || n >= (int)sizeof(msg) ||
        sendto(manager, msg, n, MSG_DONTWAIT|MSG_NOSIGNAL, NULL, 0) != n) _exit(1);
}

static _Noreturn void listen_gate(void) {
    struct pollfd ready = {gate, POLLIN, 0};
    long next = 0;
    for (;;) {
        struct timespec ts;
        if (clock_gettime(CLOCK_MONOTONIC, &ts)) _exit(1);
        long now = ts.tv_sec * 1000L + ts.tv_nsec/1000000L;
        if (now >= next) {
            if (!same_home()) _exit(1);
            report();
            arm();
            next = now+500;
        }
        int rc = poll(&ready, 1, next-now);
        if (!rc || (rc < 0 && errno == EINTR)) continue;
        if (rc < 0 || ready.revents != POLLIN) _exit(1);
        answer();
    }
}

static int refuse(const char *reason) {
    fprintf(stderr, "Execution gate refused: %s\n", reason);
    return 2;
}

int main(int argc, char **argv) {
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)) return refuse("dumpable");
    if (argc != 2 || strcmp(argv[1], "--manager-root")) return refuse("expected manager root argument");
    uid_t uid = getuid();
    gid_t gid = getgid();
    if (!uid || uid >= 1000 || uid != geteuid() ||
        !gid || gid >= 1000 || gid != getegid()) return refuse("expected locked service identity");
    struct passwd *account = getpwnam("hearthav-shield");
    if (!account || uid != account->pw_uid || gid != account->pw_gid ||
        strcmp(account->pw_dir, "/nonexistent") || strcmp(account->pw_shell, "/usr/sbin/nologin"))
        return refuse("unexpected service account");
    const char *notify = getenv("NOTIFY_SOCKET"), *watchdog = getenv("WATCHDOG_USEC");
    struct sockaddr_un addr = {.sun_family=AF_UNIX, .sun_path="/run/systemd/notify"};
    if (!notify || strcmp(notify, addr.sun_path) || !watchdog || strcmp(watchdog, "4000000"))
        return refuse("expected supervised service and four-second watchdog");
    manager = socket(AF_UNIX, SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK, 0);
    if (manager < 0 || connect(manager, (struct sockaddr *)&addr, sizeof(addr)))
        return refuse("notification socket unavailable");
    if (!manager_root()) return refuse("expected manager root and isolation");
    int dir = setup_home();
    if (dir < 0) return refuse("unsupported home mount, nested Downloads or incomplete mount table");
    sigset_t unblocked;
    sigemptyset(&unblocked);
    sigaddset(&unblocked, SIGALRM);
    sigaddset(&unblocked, SIGTERM);
    if (signal(SIGALRM, SIG_DFL) == SIG_ERR || signal(SIGTERM, SIG_DFL) == SIG_ERR ||
        sigprocmask(SIG_UNBLOCK, &unblocked, NULL)) return refuse("signal setup failed");
    gate = fanotify_init(FAN_CLOEXEC|FAN_NONBLOCK|FAN_CLASS_CONTENT,
                         O_RDONLY|O_LARGEFILE|O_NONBLOCK|O_CLOEXEC);
    if (gate < 0) return refuse("fanotify permissions unavailable");
    arm();
    if (fanotify_mark(gate, FAN_MARK_ADD|FAN_MARK_MOUNT|FAN_MARK_ONLYDIR,
                      FAN_OPEN_EXEC_PERM, dir, NULL)) return refuse("execution mark unavailable");
    close(dir);
    drop();
    confine();
    listen_gate();
}
