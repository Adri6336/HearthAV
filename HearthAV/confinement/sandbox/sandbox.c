// SPDX-License-Identifier: GPL-2.0-only
// Unprivileged offline launcher. All descendants inherit both restrictions.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/openat2.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static _Noreturn void fail(const char *message) {
    dprintf(STDERR_FILENO, "hearth-sandbox: %s\n", message);
    _exit(125);
}

static int beneath(int dir, const char *name) {
    struct open_how how = {
        .flags = O_PATH | O_NOFOLLOW | O_CLOEXEC,
        .resolve = RESOLVE_BENEATH | RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS
    };
    int fd = syscall(SYS_openat2, dir, name, &how, sizeof(how));
    if (fd < 0) fail("cannot pin entry on the scratch filesystem");
    return fd;
}

// Landlock mediates the opened path. A second link inside the project would
// expose an outside inode. Check a private, quiescent copy before running it.
static void inspect(int dir, int depth, unsigned *count) {
    if (depth > 64) fail("scratch tree too deep");
    DIR *stream = fdopendir(openat(dir, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (!stream) fail("cannot inspect scratch directory");
    for (;;) {
        errno = 0;
        struct dirent *item = readdir(stream);
        if (!item) {
            if (errno) fail("cannot list scratch directory");
            break;
        }
        if (!strcmp(item->d_name, ".") || !strcmp(item->d_name, "..")) continue;
        if (++*count > 100000) fail("scratch tree too large");
        int fd = beneath(dir, item->d_name);
        struct stat st;
        if (fstat(fd, &st) || st.st_uid != getuid()) fail("foreign scratch entry");
        if (S_ISDIR(st.st_mode)) inspect(fd, depth + 1, count);
        else if ((!S_ISREG(st.st_mode) && !S_ISLNK(st.st_mode)) || st.st_nlink != 1)
            fail("unexpected device, IPC file or hard link");
        close(fd);
    }
    closedir(stream);
}

static int project(const char *path) {
    const char allowed[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.";
    if (strncmp(path, "/tmp/", 5) || !path[5] || path[5] == '.' ||
        strspn(path + 5, allowed) != strlen(path + 5)) fail("expected a direct child of /tmp");
    int base = open("/tmp", O_DIRECTORY | O_PATH | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (base < 0 || fstat(base, &st) || !(st.st_mode & S_ISVTX) || st.st_uid == getuid())
        fail("untrusted temporary directory");
    int dir = beneath(base, path + 5);
    close(base);
    if (fstat(dir, &st) || !S_ISDIR(st.st_mode) || st.st_uid != getuid() ||
        (st.st_mode & 07777) != 0700) fail("scratch directory must be private and mode 0700");
    unsigned count = 0;
    inspect(dir, 0, &count);
    if (fchdir(dir)) fail("cannot enter scratch directory");
    return dir;
}

static void grant(int set, int fd, uint64_t access) {
    struct landlock_path_beneath_attr rule = {.parent_fd = fd, .allowed_access = access};
    if (syscall(SYS_landlock_add_rule, set, LANDLOCK_RULE_PATH_BENEATH, &rule, 0))
        fail("cannot add Landlock rule");
}

static void runtime(int set, const char *path, uint64_t access) {
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd == -1 && errno == ENOENT) return;
    struct stat st;
    if (fd == -1 || fstat(fd, &st) || st.st_uid == getuid() ||
        (!S_ISCHR(st.st_mode) && (st.st_mode & 0022))) fail("untrusted system runtime");
    grant(set, fd, access);
    close(fd);
}

static int restrict_files(int dir) {
    int abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 1) fail("Landlock ABI 1 or newer required");
    // Stable UAPI prefixes, supporting ABI 1 (Linux 5.15 LTS), ABI 2 (Linux 6.1 LTS),
    // and ABI 3+ dynamically, restricting newer network and IPC rights when present.
    uint64_t fs_mask = (1ULL << 13) - 1;
    if (abi >= 2) fs_mask |= 1ULL << 13; // LANDLOCK_ACCESS_FS_REFER
    if (abi >= 3) fs_mask |= 1ULL << 14; // LANDLOCK_ACCESS_FS_TRUNCATE
    if (abi >= 5) fs_mask |= 1ULL << 15; // LANDLOCK_ACCESS_FS_IOCTL_DEV
    if (abi >= 9) fs_mask |= 1ULL << 16;
    struct ll_ruleset_attr { uint64_t fs, net, scoped; } rules = {
        .fs = fs_mask, .net = abi >= 4 ? 3ULL : 0, .scoped = abi >= 6 ? 3ULL : 0
    };
    if (abi >= 10) rules.net |= 3ULL << 2;
    size_t attr_size = abi >= 6 ? sizeof(rules) :
                       abi >= 4 ? offsetof(struct ll_ruleset_attr, scoped) :
                                  offsetof(struct ll_ruleset_attr, net);
    int set = syscall(SYS_landlock_create_ruleset, &rules, attr_size, 0);
    if (set < 0) fail("cannot create Landlock ruleset");
    const uint64_t read = LANDLOCK_ACCESS_FS_READ_FILE, write = LANDLOCK_ACCESS_FS_WRITE_FILE;
    const uint64_t tree = read | LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_EXECUTE;
    // REFER (ABI 2) and TRUNCATE (ABI 3) masked dynamically to handled fs_mask.
    uint64_t proj_access = (tree | write | LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
          LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_SYM |
          (1ULL << 13) | (1ULL << 14)) & fs_mask;
    grant(set, dir, proj_access);
    const char *roots[] = {"/bin", "/lib", "/lib64", "/usr/bin", "/usr/lib",
                           "/usr/lib64", "/usr/share", "/usr/include", NULL};
    for (int i = 0; roots[i]; i++) runtime(set, roots[i], tree);
    runtime(set, "/etc/ld.so.cache", read);
    runtime(set, "/etc/mime.types", read);
    runtime(set, "/etc/os-release", read);
    runtime(set, "/etc/lsb-release", read);
    runtime(set, "/etc/debian_version", read);
    runtime(set, "/dev/null", read | write);
    runtime(set, "/dev/zero", read);
    runtime(set, "/dev/urandom", read);
    runtime(set, "/dev/random", read);
    if (syscall(SYS_landlock_restrict_self, set, 0)) fail("cannot apply Landlock");
    close(set);
    if (open("/etc/passwd", O_RDONLY | O_CLOEXEC) != -1 || errno != EACCES)
        fail("filesystem restriction self-check failed");
    return abi;
}

// No host terminal, pipes, sockets, pre-opened secrets or agent channels.
// The only output is an untrusted file in the disposable project.
static void redirect(int dir, const char *path) {
    char log[48];
    unsigned long long token;
    if (getrandom(&token, sizeof(token), 0) != sizeof(token)) fail("cannot name log");
    snprintf(log, sizeof(log), ".hearth-%016llx.log", token);
    int output = openat(dir, log, O_CLOEXEC | O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    int input = open("/dev/null", O_CLOEXEC | O_RDONLY | O_NOFOLLOW);
    if (input < 0 || output < 0) fail("cannot create private output");
    dprintf(STDERR_FILENO, "Sandbox output in %s/%s\n", path, log);
    if (dup2(input, 0) != 0 || dup2(output, 1) != 1 || dup2(output, 2) != 2 ||
        syscall(SYS_close_range, 3u, ~0u, 0)) fail("cannot replace inherited descriptors");
}

#include "filter.h"

int main(int argc, char **argv) {
    if (argc < 4 || strcmp(argv[2], "--") || argv[3][0] != '/')
        fail("usage: hearth-sandbox /tmp/PROJECT -- /absolute/command [args...]");
    struct __user_cap_header_struct header = {.version = _LINUX_CAPABILITY_VERSION_3};
    struct __user_cap_data_struct caps[2] = {{0}};
    uid_t real, effective, saved;
    gid_t group, egid, sgid;
    if (getresuid(&real, &effective, &saved) || getresgid(&group, &egid, &sgid) ||
        !real || !group || real != effective || real != saved || group != egid || group != sgid ||
        syscall(SYS_capget, &header, caps) || caps[0].permitted || caps[1].permitted ||
        caps[0].inheritable || caps[1].inheritable) fail("requires an unprivileged user");
    for (int i = 0; i < 3; i++)
        if (fcntl(i, F_GETFD) < 0) fail("expected three standard descriptors");
    struct rlimit zero = {0, 0};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || setrlimit(RLIMIT_CORE, &zero) ||
        syscall(SYS_close_range, 3u, ~0u, 0) || clearenv()) fail("cannot secure process");
    umask(0077);
    int dir = project(argv[1]);
    if (setenv("HOME", argv[1], 1) || setenv("TMPDIR", argv[1], 1) ||
        setenv("PWD", argv[1], 1) || setenv("PATH", "/usr/bin:/bin", 1) ||
        setenv("LANG", "C.UTF-8", 1) || setenv("PYTHONNOUSERSITE", "1", 1) ||
        setenv("PIP_DISABLE_PIP_VERSION_CHECK", "1", 1) || setenv("PIP_NO_INDEX", "1", 1) ||
        setenv("CARGO_NET_OFFLINE", "true", 1) || setenv("npm_config_offline", "true", 1) ||
        setenv("npm_config_audit", "false", 1)) fail("cannot sanitize environment");
    int abi = restrict_files(dir);
    redirect(dir, argv[1]);
    restrict_calls(abi);
    execv(argv[3], argv + 3);
    fail("cannot execute requested command");
}
