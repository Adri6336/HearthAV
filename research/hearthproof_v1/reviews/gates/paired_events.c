// SPDX-License-Identifier: GPL-2.0-only
// Exercise the reviewed C policy with memory-only request and metadata doubles.
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

enum { QUEUE = 403, PROC = 550, FIRST = 820, MAX_BATCH = 24 };
static struct fanotify_event_metadata packets[MAX_BATCH];
static const char *targets[MAX_BATCH];
static unsigned count, responses, closed_count;
static int selected_mount, mode, present_home;

static ssize_t events_read(int fd, void *buf, size_t capacity) {
    size_t n = count * sizeof(*packets);
    assert(fd == QUEUE && n > 0 && n <= capacity);
    memcpy(buf, packets, n);
    return (ssize_t)n;
}

static ssize_t events_write(int fd, const void *buf, size_t n) {
    const struct fanotify_response *r = buf;
    assert(fd == QUEUE && n == sizeof(*r) && responses < count);
    assert(r->fd == packets[responses].fd);
    assert(r->response == FAN_ALLOW || r->response == FAN_DENY);
    putchar(r->response == FAN_ALLOW ? 'A' : 'D');
    responses++;
    return (ssize_t)n;
}

static int event_close(int fd) {
    assert(closed_count < count && fd == packets[closed_count].fd);
    closed_count++;
    return 0;
}

static ssize_t event_link(int fd, const char *name, char *buf, size_t capacity) {
    assert(fd == PROC);
    for (unsigned i = 0; i < count; i++) {
        char slot[32];
#if DIRECT
        snprintf(slot, sizeof(slot), "%d", packets[i].fd);
#else
        snprintf(slot, sizeof(slot), "%d/exe", packets[i].pid);
#endif
        if (strcmp(name, slot)) continue;
        size_t n = strlen(targets[i]);
        assert(n < capacity);
        memcpy(buf, targets[i], n);
        return (ssize_t)n;
    }
    abort();
}

static int source_stat(int fd, const char *path, int flags, unsigned mask, struct statx *st) {
    (void)flags;
    memset(st, 0, sizeof(*st));
    st->stx_mask = mask;
    st->stx_ino = 77;
    st->stx_mnt_id = selected_mount;
    st->stx_mode = S_IFDIR | 0755;
    if (fd == PROC && !strcmp(path,"home")) {
        st->stx_mnt_id += !present_home;
    } else if (fd == AT_FDCWD && !strcmp(path,"/")) {
        st->stx_mnt_id += mode != 3;
        st->stx_ino += mode == 2;
    } else {
        assert(fd == STDIN_FILENO && !*path);
        if (mode == 4) st->stx_mask &= ~STATX_MNT_ID;
    }
    return 0;
}

#if NEW
static int root_flags(const char *path, struct statvfs *flags) {
    assert(!strcmp(path,"/"));
    flags->f_flag = mode == 1 ? 0 : ST_RDONLY;
    return 0;
}

static int descriptor_type(int fd, int operation, ...) {
    assert(fd == STDIN_FILENO && operation == F_GETFL);
    return O_RDONLY;
}

static FILE *source_table(const char *path, const char *access) {
    assert(!strcmp(path, "/proc/1/mountinfo") && !strcmp(access, "re"));
    if (mode == 6) return NULL;
    static char text[512];
    int n = snprintf(text, sizeof(text),
            "31 19 0:13 / /run rw - tmpfs none rw\n%d 17 7:89 / %s rw - ext4 none rw\n",
            selected_mount, mode == 5 ? "/archive" : "/");
    assert(n > 0 && (unsigned)n < sizeof(text));
    return fmemopen(text, (size_t)n, "r");
}
#define fopen(...) source_table(__VA_ARGS__)
#define fcntl(...) descriptor_type(__VA_ARGS__)
#define statvfs(...) root_flags(__VA_ARGS__)
#endif
#define statx(...) source_stat(__VA_ARGS__)
#define readlinkat(...) event_link(__VA_ARGS__)
#define read(...) events_read(__VA_ARGS__)
#define write(...) events_write(__VA_ARGS__)
#define close(...) event_close(__VA_ARGS__)
#define main uncalled_service_entry
#if DIRECT
#include "HearthAV/confinement/exec-gate/gate.c"
#else
#include "HearthAV/native/shield/shield.c"
#endif
#undef main

int main(int argc, char **argv) {
    assert(argc > 2 && argc <= MAX_BATCH + 2);
    selected_mount = atoi(argv[1]);
    assert(selected_mount > 0);
    count = (unsigned)argc - 2;
    for (unsigned i = 0; i < count; i++) {
        targets[i] = argv[i + 2];
        packets[i] = (struct fanotify_event_metadata){
            .event_len = sizeof(*packets), .metadata_len = sizeof(*packets),
            .vers = FANOTIFY_METADATA_VERSION, .fd = FIRST + (int)i, .pid = 2800 + (int)i,
            .mask = DIRECT ? FAN_OPEN_EXEC_PERM : FAN_OPEN_PERM
        };
    }
#if DIRECT
    root = links = PROC;
    gate = QUEUE;
    home.stx_ino = 77;
    home.stx_mnt_id = selected_mount;
    for (present_home = 1; present_home >= 0; present_home--) putchar(same_home() ? '1' : '0');
    putchar('\n');
    answer();
    assert(denied + allowed == count && !overflow && !unknown);
#else
    barrier = QUEUE;
    for (unsigned i = 0; i < count; i++)
        putchar(input_deny(PROC, packets[i].pid) ? 'D' : 'A');
    putchar('\n');
#if NEW
    answer(PROC);
    assert(denied * 2 == count && !overflow && !gaps);
#else
    // The historical input loop is inline in service startup. Do not invoke it.
    printf("classifier-only");
#endif
#endif
#if DIRECT || NEW
    assert(closed_count == count && responses == count);
#endif
    putchar('\n');
#if NEW
    for (mode = 0; mode < 7; mode++) putchar(manager_root() ? '1' : '0');
    putchar('\n');
#endif
    return 0;
}
