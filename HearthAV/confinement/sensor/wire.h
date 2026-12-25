// SPDX-License-Identifier: GPL-2.0-only
#ifndef HEARTH_WIRE_H
#define HEARTH_WIRE_H
#include <stdio.h>
#include <string.h>
#include "event.h"

#define LINE_SIZE 384
// The private stream uses fixed little-endian records (<6Q6I16s). Reuse
// the kernel drop-counter slot only for loss deltas. Never leak comm tail
// bytes, even when the task supplied arbitrary data or no NUL.
static int prepare(struct event *frame, __u32 uid, const struct event *e) {
    if (e->kind >= LOSS || e->category >= NUM_CLASSES ||
        !e->pid || !e->start || !e->ts) return -1;
    *frame = *e;
    frame->uid = uid;
    frame->dropped = 0;
    memset(frame->comm, 0, sizeof(frame->comm));
    for (size_t i = 0; i + 1 < sizeof(frame->comm) && e->comm[i]; i++) {
        unsigned char c = e->comm[i];
        frame->comm[i] = ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
                          (c >= 'A' && c <= 'Z') || strchr("+_.-", c)) ? c : '_';
    }
    return 0;
}

static int encode(char *line, const struct event *e) {
    static const char *const kinds[LOSS] = {
        [FORK]="fork", [EXEC]="exec", [EXIT]="exit", [OPEN]="open", [WRITE]="write",
        [CONNECT]="connect", [SENDMSG]="sendmsg", [MEMFD]="memfd", [EXECVEAT]="execveat",
        [RWX]="rwx", [MPROTECT]="mprotect", [ANON_EXEC]="anon_exec", [PTRACE]="ptrace",
        [VM_WRITEV]="process_vm_writev", [IO_URING]="io_uring", [USERNS]="userns", [MODULE]="module",
        [RENAME]="rename", [UNLINK]="unlink", [TRUNCATE]="truncate"
    };
    static const char *const classes[NUM_CLASSES] = {
        [OTHER]="other", [CREDENTIAL]="credential", [DOCUMENT]="document",
        [PERSISTENCE]="persistence", [DOWNLOAD]="download", [TCP]="tcp", [UDP]="udp", [DNS]="dns",
        [LOCAL_DNS]="dns", [MEMFD_EXEC]="memfd", [USER_EXEC]="user_exec",
        [INTERPRETER]="interpreter", [SENSITIVE_PERSISTENCE]="sensitive_persistence"
    };
    if (e->kind == LOSS) {
        int n = snprintf(line, LINE_SIZE, "{\"v\":1,\"kind\":\"loss\",\"ts\":%llu,"
                         "\"uid\":%u,\"count\":%llu}\n", e->ts, e->uid, e->dropped);
        return n > 0 && n < LINE_SIZE ? n : -1;
    }
    if (e->kind >= LOSS || e->category >= NUM_CLASSES) return -1;
    const char *network = "";
    if (e->kind == CONNECT || e->kind == SENDMSG)
        network = e->category == LOCAL_DNS ? ",\"external\":false" : ",\"external\":true";
    int n = snprintf(line, LINE_SIZE, "{\"v\":1,\"kind\":\"%s\",\"ts\":%llu,\"uid\":%u,"
                     "\"pid\":%u,\"start\":%llu,\"ppid\":%u,\"pstart\":%llu,\"cgroup\":%llu,"
                     "\"comm\":\"%s\",\"dev\":%u,\"ino\":%llu,\"class\":\"%s\"%s}\n",
                     kinds[e->kind], e->ts, e->uid, e->pid, e->start, e->ppid, e->pstart,
                     e->cgroup, e->comm, e->dev, e->ino, classes[e->category], network);
    return n > 0 && n < LINE_SIZE ? n : -1;
}
#endif
