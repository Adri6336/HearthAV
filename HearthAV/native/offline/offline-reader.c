// SPDX-License-Identifier: GPL-2.0-only
// Recovery media only. No setuid installation, persistent privileges or file writes.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <inttypes.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <linux/openat2.h>
#include <openssl/evp.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <unistd.h>

#define MIB (1024LL*1024)
#define MAX_FILES 32
#define MAX_NAMES 1024
#define BELOW (RESOLVE_BENEATH | RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)

struct file {
    int fd;
    char name[160];
    struct stat before;
};
static struct file files[MAX_FILES];
static unsigned count;
static off_t capacity = 1024*MIB;

static void fail(const char *msg) {
    fprintf(stderr, "HearthAV offline reader refused the request (%s).\n", msg);
    exit(2);
}

static int pin_at(int dir, const char *name, int flags, unsigned long resolve) {
    struct open_how how = {.flags = (unsigned long)flags | O_CLOEXEC, .resolve = resolve};
    return (int)syscall(SYS_openat2, dir, name, &how, sizeof how);
}

static bool versioned(const char *name) {
    const char *version;
    if (strncmp(name, "vmlinuz-", 8) == 0) version = name + 8;
    else if (strncmp(name, "System.map-", 11) == 0) version = name + 11;
    else return false;
    const char *allowed = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._+~-";
    return *version >= '0' && *version <= '9' && strlen(version) <= 128 &&
           strspn(version, allowed) == strlen(version);
}

static bool same_file(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_mode == b->st_mode &&
           a->st_size == b->st_size && a->st_nlink == b->st_nlink &&
           a->st_uid == b->st_uid && a->st_gid == b->st_gid &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

static int safe_dir(int parent, const char *name, dev_t dev) {
    int fd = pin_at(parent, name, O_DIRECTORY | O_RDONLY, BELOW);
    struct stat s;
    if (fd < 0 || fstat(fd, &s) || s.st_dev != dev || s.st_uid || (s.st_mode & 0022))
        fail("missing or unsafe system directory");
    return fd;
}

// Pin first so an arbitrary object supplied by an untrusted disk is never activated.
static bool prepare(int dir, const char *leaf, const char *prefix, dev_t dev, bool fatal) {
    int pin = pin_at(dir, leaf, O_PATH, BELOW);
    if (pin < 0 && errno == ENOENT) return true;  // The caller reports missing coverage.
    if (pin < 0 || count == MAX_FILES) {
        if (fatal) fail("unsafe path or file count");
        fprintf(stderr, "HearthAV offline reader skipped unsafe entry %s%s.\n", prefix, leaf);
        return false;
    }
    struct file *item = &files[count];
    struct stat *s = &item->before;
    if (fstat(pin, s) || s->st_dev != dev || !S_ISREG(s->st_mode) || s->st_uid ||
        s->st_nlink != 1 || (s->st_mode & 0022) || s->st_size <= 0 ||
        s->st_size > (strcmp(prefix, "boot/") == 0 ? 512*MIB : 4*MIB) ||
        s->st_size > capacity) {
        close(pin);
        if (fatal) fail("invalid file type, owner, links, permissions or size");
        fprintf(stderr, "HearthAV offline reader skipped anomalous entry %s%s.\n", prefix, leaf);
        return false;
    }
    capacity -= s->st_size;
    char proc[64];
    snprintf(proc, sizeof proc, "/proc/self/fd/%d", pin);
    item->fd = open(proc, O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    struct stat current;
    if (item->fd < 0 || fstat(item->fd, &current) || !same_file(s, &current)) {
        if (item->fd >= 0) close(item->fd);
        close(pin);
        capacity += s->st_size;
        if (fatal) fail("unstable descriptor");
        fprintf(stderr, "HearthAV offline reader skipped unstable entry %s%s.\n", prefix, leaf);
        return false;
    }
    close(pin);
    int n = snprintf(item->name, sizeof item->name, "%s%s", prefix, leaf);
    if (n < 0 || (size_t)n >= sizeof item->name) {
        close(item->fd);
        capacity += s->st_size;
        if (fatal) fail("file name too long");
        return false;
    }
    count++;
    return true;
}

static void drop_privileges(void) {
    const uid_t nobody = 65534;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_KEEPCAPS, 0, 0, 0, 0) ||
        setgroups(0, NULL) || setresgid(nobody, nobody, nobody) ||
        setresuid(nobody, nobody, nobody) || prctl(PR_SET_DUMPABLE, 0, 0, 0, 0))
        fail("privilege drop");
    uid_t r, e, s;
    gid_t gr, ge, gs;
    struct __user_cap_header_struct hdr = { .version = _LINUX_CAPABILITY_VERSION_3 };
    struct __user_cap_data_struct caps[2] = {{0}};
    if (getresuid(&r,&e,&s) || getresgid(&gr,&ge,&gs) || r != nobody || e != nobody ||
        s != nobody || gr != nobody || ge != nobody || gs != nobody || getgroups(0,NULL) != 0 ||
        syscall(SYS_capget, &hdr, caps)) fail("cannot verify privilege drop");
    for (unsigned i = 0; i < 2; ++i)
        if (caps[i].effective || caps[i].permitted || caps[i].inheritable) fail("retained capabilities");
}

static void hex(const unsigned char *bytes) {
    for (int i = 0; i < 32; ++i) printf("%02x", (unsigned)bytes[i]);
}

static void inspect(const struct file *item) {
    const struct stat *s = &item->before;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx || !EVP_DigestInit_ex(ctx, EVP_sha256(), NULL)) fail("hash setup");
    unsigned char buf[65536], digest[32], capdigest[32];
    off_t left = s->st_size;
    while (left) {
        ssize_t n = read(item->fd, buf, left < (off_t)sizeof buf ? (size_t)left : sizeof buf);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0 || !EVP_DigestUpdate(ctx, buf, (size_t)n)) fail("incomplete read");
        left -= n;
    }
    ssize_t tail;
    do { tail = read(item->fd, buf, 1); } while (tail < 0 && errno == EINTR);
    if (tail != 0 || !EVP_DigestFinal_ex(ctx, digest, NULL))
        fail("size or hash mismatch");
    EVP_MD_CTX_free(ctx);
    ssize_t ncaps = fgetxattr(item->fd, "security.capability", buf, sizeof buf);
    if (ncaps < 0 && errno != ENODATA) fail("capability read");
    if (ncaps >= 0 && !EVP_Digest(buf, (size_t)ncaps, capdigest, NULL, EVP_sha256(), NULL))
        fail("capability hash");
    struct stat after;
    if (fstat(item->fd, &after) || !same_file(s, &after)) fail("file changed");
    close(item->fd);
    printf("%s %ju %ju %ju %ju %ju %jd %jd %ld %jd %ld ", item->name,
           (uintmax_t)s->st_dev, (uintmax_t)s->st_ino, (uintmax_t)s->st_mode,
           (uintmax_t)s->st_uid, (uintmax_t)s->st_gid, (intmax_t)s->st_size,
           (intmax_t)s->st_mtim.tv_sec, s->st_mtim.tv_nsec,
           (intmax_t)s->st_ctim.tv_sec, s->st_ctim.tv_nsec);
    hex(digest);
    putchar(' ');
    if (ncaps >= 0) hex(capdigest); else putchar('-');
    putchar('\n');
}

static int volume(const char *path, struct stat *target) {
    int root = pin_at(AT_FDCWD, path, O_DIRECTORY | O_RDONLY, RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS);
    struct stat live;
    struct statfs fs, proc;
    struct statvfs vfs;
    const unsigned long flags = ST_RDONLY | ST_NOSUID | ST_NODEV | ST_NOEXEC;
    if (root < 0 || stat("/", &live) || fstat(root, target) || live.st_dev == target->st_dev ||
        target->st_ino != 2 || target->st_uid || (target->st_mode & 0022) ||
        fstatfs(root,&fs) || fs.f_type != EXT4_SUPER_MAGIC ||
        fstatvfs(root,&vfs) || (vfs.f_flag & flags) != flags ||
        statfs("/proc/self/fd", &proc) || proc.f_type != PROC_SUPER_MAGIC)
        fail("expected a separate read-only ext4 root with nosuid,nodev,noexec");

    return root;
}

int main(int argc, char **argv) {
    if ((argc != 2 && argc != 3) || argv[1][0] != '/' || (argc == 3 && argv[2][0] != '/') || getuid() != 0 || geteuid() != 0)
        fail("expected a privileged recovery session and absolute mount paths");
    struct rlimit limit = {0,0};
    if (setrlimit(RLIMIT_CORE, &limit) || prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) ||
        close_range(3, ~0U, 0) || clearenv()) fail("process isolation");
    struct stat target, bootstat;
    int root = volume(argv[1], &target);
    int etc = safe_dir(root, "etc", target.st_dev);
    int sub = safe_dir(etc, "sudoers.d", target.st_dev);
    prepare(etc, "sudoers", "etc/", target.st_dev, true);
    prepare(sub, "README", "etc/sudoers.d/", target.st_dev, true);
    close(sub);
    close(etc);
    int boot;
    if (argc == 3) {
        boot = volume(argv[2], &bootstat);
        if (target.st_dev == bootstat.st_dev) fail("duplicate volumes");
    } else {
        bootstat = target;
        boot = safe_dir(root, "boot", target.st_dev);
    }
    DIR *directory = fdopendir(boot);
    if (!directory) fail("boot directory");
    unsigned skipped = 0;
    for (unsigned i = 0; ; i++) {
        errno = 0;
        struct dirent *entry = readdir(directory);
        if (!entry) {
            if (errno) fail("incomplete directory");
            break;
        }
        if (i >= MAX_NAMES) fail("directory size");
        if (versioned(entry->d_name) && !prepare(boot, entry->d_name, "boot/", bootstat.st_dev, false))
            skipped++;
    }
    closedir(directory);
    close(root);
    drop_privileges();
    if (!OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL)) fail("crypto setup");
    if (argc == 3) printf("BOOT %ju %ju\n", (uintmax_t)bootstat.st_dev, (uintmax_t)bootstat.st_ino);
    printf("HAVR1 %ju %ju %u %u\n", (uintmax_t)target.st_dev, (uintmax_t)target.st_ino,
           (unsigned)geteuid(), count);
    if (skipped) fprintf(stderr, "HearthAV offline reader skipped %u anomalous /boot entries.\n", skipped);
    for (unsigned i = 0; i < count; ++i) inspect(&files[i]);
    return fflush(stdout) || ferror(stdout) ? 2 : 0;
}
