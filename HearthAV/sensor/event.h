// SPDX-License-Identifier: GPL-2.0-only
#ifndef HEARTH_EVENT_H
#define HEARTH_EVENT_H

#include <linux/types.h>
#include <linux/mman.h>
#include <linux/sched.h>
#include <asm/unistd_64.h>

enum kind {
    FORK, EXEC, EXIT, OPEN, WRITE, CONNECT, SENDMSG, MEMFD, EXECVEAT,
    RWX, MPROTECT, ANON_EXEC, PTRACE, VM_WRITEV, IO_URING, USERNS, MODULE,
    RENAME, UNLINK, TRUNCATE, LOSS, HEARTBEAT, NUM_KINDS
};
enum category {
    OTHER, CREDENTIAL, DOCUMENT, PERSISTENCE, DOWNLOAD, TCP, UDP, DNS, LOCAL_DNS,
    MEMFD_EXEC, USER_EXEC, INTERPRETER, SENSITIVE_PERSISTENCE, NUM_CLASSES
};
struct component {
    char bytes[32];
};

struct event {
    __u64 ts, start, pstart, cgroup, ino, dropped;
    __u32 pid, ppid, dev, kind, category, uid;
    char comm[16];
};
_Static_assert(sizeof(struct event) == 88, "binary stream ABI");

static inline int memory_kind(long id, unsigned long prot, unsigned long flags) {
    if (!(prot & PROT_EXEC)) return NUM_KINDS;
    if (prot & PROT_WRITE) return RWX;
    if (id == __NR_mprotect || id == __NR_pkey_mprotect) return MPROTECT;
    return (flags & MAP_ANONYMOUS) ? ANON_EXEC : NUM_KINDS;
}

// Network byte order. Do not send endpoint addresses or ports to userspace.
static inline int external_ipv4(const unsigned char *a) {
    return a[0] != 127 && (a[0] || a[1] || a[2] || a[3]);
}

static inline int external_ipv6(const unsigned char *a) {
    if (a[0] || a[1] || a[2] || a[3] || a[4] || a[5] || a[6] || a[7] || a[8] || a[9])
        return 1;
    if (a[10] == 255 && a[11] == 255) return external_ipv4(a + 12);
    return a[10] || a[11] || a[12] || a[13] || a[14] || a[15] > 1;
}

static inline int socket_class(int ipv6, const unsigned char *a, __u16 port, int stream) {
    if (!port) return OTHER;
    if (ipv6 ? external_ipv6(a) : external_ipv4(a))
        return port == 53 ? DNS : stream ? TCP : UDP;
    // Keep localhost resolvers distinct from remote endpoints. Ignore
    // unspecified addresses, including the IPv4-mapped form.
    if (port == 53 && (ipv6 ? (a[10] == 255 ? a[12] == 127 : a[15] == 1)
                            : a[0] == 127)) return LOCAL_DNS;
    return OTHER;
}
#endif
