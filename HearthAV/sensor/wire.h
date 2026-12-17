// SPDX-License-Identifier: GPL-2.0-only
#ifndef HEARTH_WIRE_H
#define HEARTH_WIRE_H
#include <stdio.h>
#include <string.h>
#include "event.h"

#define LINE_SIZE 384
static int encode(char *line, __u32 uid, const struct event *e) {
    static const char *const kinds[NUM_KINDS] = {
        [FORK]="fork", [EXEC]="exec", [EXIT]="exit", [OPEN]="open", [WRITE]="write",
        [CONNECT]="connect", [SENDMSG]="sendmsg", [MEMFD]="memfd", [EXECVEAT]="execveat",
        [RWX]="rwx", [MPROTECT]="mprotect", [ANON_EXEC]="anon_exec", [PTRACE]="ptrace",
        [VM_WRITEV]="process_vm_writev", [IO_URING]="io_uring", [USERNS]="userns", [MODULE]="module"
    };
    static const char *const classes[NUM_CLASSES] = {
        [OTHER]="other", [CREDENTIAL]="credential", [DOCUMENT]="document",
        [PERSISTENCE]="persistence", [DOWNLOAD]="download", [TCP]="tcp", [UDP]="udp", [DNS]="dns"
    };
    if (e->kind >= NUM_KINDS || e->category >= NUM_CLASSES ||
        !e->pid || !e->start || !e->ts) return -1;
    // Task names are user controlled and may contain arbitrary bytes.
    char comm[sizeof(e->comm)] = {};
    for (size_t i = 0; i + 1 < sizeof(comm) && e->comm[i]; i++) {
        unsigned char c = e->comm[i];
        comm[i] = ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
                   (c >= 'A' && c <= 'Z') || strchr("+_.-", c)) ? c : '_';
    }
    int n = snprintf(line, LINE_SIZE, "{\"v\":1,\"kind\":\"%s\",\"ts\":%llu,\"uid\":%u,"
                     "\"pid\":%u,\"start\":%llu,\"ppid\":%u,\"pstart\":%llu,\"cgroup\":%llu,"
                     "\"comm\":\"%s\",\"dev\":%u,\"ino\":%llu,\"class\":\"%s\"%s}\n",
                     kinds[e->kind], e->ts, uid, e->pid, e->start, e->ppid, e->pstart,
                     e->cgroup, comm, e->dev, e->ino, classes[e->category],
                     e->kind == CONNECT || e->kind == SENDMSG ? ",\"external\":true" : "");
    return n > 0 && n < LINE_SIZE ? n : -1;
}

static int encode_loss(char *line, __u32 uid, __u64 ts, __u64 count) {
    int n = snprintf(line, LINE_SIZE, "{\"v\":1,\"kind\":\"loss\",\"ts\":%llu,"
                     "\"uid\":%u,\"count\":%llu}\n", ts, uid, count);
    return n > 0 && n < LINE_SIZE ? n : -1;
}
#endif
