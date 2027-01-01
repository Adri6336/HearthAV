// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/posix_acl.h>
#include <linux/posix_acl_xattr.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>
#include "report.h"

static __u64 timestamp(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) return 0;
    return now.tv_sec * 1000000000ULL + now.tv_nsec;
}

// The dynamic service identity owns a private systemd RuntimeDirectory.
// Grant the enrolled UID search only. No account may list, create or replace
// files there. The resulting group-mode mask is 010, group:: is still 000.
static int directory(int fd, __u32 uid) {
    struct stat st;
    if (fstat(fd, &st) || st.st_uid != getuid() || (st.st_mode & 07777) != 0700) return -1;
    const struct {
        struct posix_acl_xattr_header header;
        struct posix_acl_xattr_entry entries[5];
    } acl = {
        {htole32(POSIX_ACL_XATTR_VERSION)},
        {{htole16(ACL_USER_OBJ), htole16(7), ACL_UNDEFINED_ID},
         {htole16(ACL_USER), htole16(1), htole32(uid)},
         {htole16(ACL_GROUP_OBJ), 0, ACL_UNDEFINED_ID},
         {htole16(ACL_MASK), htole16(1), ACL_UNDEFINED_ID},
         {htole16(ACL_OTHER), 0, ACL_UNDEFINED_ID}}
    };
    if (fsetxattr(fd, "system.posix_acl_access", &acl, sizeof(acl), 0) ||
        fstat(fd, &st) || (st.st_mode & 07777) != 0710) return -1;
    return 0;
}

static int publish(const struct report *out, const struct totals *totals, int journal) {
    static const char *const names[SCOPE_COUNT] = {
        [DOWNLOADS]="downloads", [SSH]="ssh", [GNUPG]="gnupg", [CLOUD]="cloud",
        [BROWSER]="browser", [DOCUMENTS]="documents", [HARDLINK]="hardlink",
        [DEVELOPER]="developer", [STARTUP]="startup",
        [MAPPING]="mapping", [PTRACE]="ptrace", [UNRESOLVED]="unresolved"
    };
    __u64 ts = timestamp();
    if (!ts) return -1;
    char line[768];
    int n = snprintf(line, sizeof(line), "{\"v\":2,\"uid\":%u,\"generation\":%llu,"
                     "\"ts\":%llu,\"counts\":{", out->uid, out->generation, ts);
    if (n <= 0 || n >= (int)sizeof(line)) return -1;
    for (int i = 1; i < SCOPE_COUNT; i++) {
        int more = snprintf(line+n, sizeof(line)-n, "%s\"%s\":%llu", i > 1 ? "," : "",
                            names[i], totals->count[i]);
        if (more <= 0 || more >= (int)sizeof(line)-n) return -1;
        n += more;
    }
    if (n+4 > (int)sizeof(line)) return -1;
    memcpy(line+n, "}}\n", 4);
    n += 3;
    if (journal) fprintf(stderr, "HearthAV policy denials %s", line);

    int fd = openat(out->dir, ".next", O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC|O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    int failed = write(fd, line, n) != n || fchmod(fd, 0644);
    if (close(fd) || failed || renameat(out->dir, ".next", out->dir, "denials")) {
        unlinkat(out->dir, ".next", 0);
        return -1;
    }
    return 0;
}

int start_report(struct report *out, __u32 uid) {
    char path[64];
    snprintf(path, sizeof(path), "/run/hearthav-protect-%u", uid);
    out->dir = open(path, O_DIRECTORY|O_CLOEXEC|O_RDONLY|O_NOFOLLOW);
    if (out->dir < 0 || directory(out->dir, uid)) return -1;
    out->uid = uid;
    if (unlinkat(out->dir, ".next", 0) && errno != ENOENT) return -1;
    out->generation = timestamp();
    return out->generation ? publish(out, &out->previous, 0) : -1;
}

// One redacted journal record per changed snapshot at most once per second.
// A transient runtime filesystem error must not detach the policy.
void update_report(struct report *out) {
    struct totals now = {0};
    for (int i = 1; i < SCOPE_COUNT; i++)
        now.count[i] = __atomic_load_n(&out->live->count[i], __ATOMIC_RELAXED);
    int changed = memcmp(&now, &out->previous, sizeof(now)) != 0;
    if (!changed && !out->failed) return;
    int failed = publish(out, &now, changed);
    if (failed && !out->failed) fputs("Cannot publish policy denial counters\n", stderr);
    out->previous = now;
    out->failed = failed;
}
