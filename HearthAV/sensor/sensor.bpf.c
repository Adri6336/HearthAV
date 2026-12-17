// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <linux/fcntl.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "event.h"

// Minimal CO-RE field projections. All kernel offsets are relocated from BTF.
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to=record)
struct qstr { unsigned int len; const unsigned char *name; };
struct dentry { struct dentry *d_parent; struct qstr d_name; };
struct path { struct dentry *dentry; };
struct super_block { unsigned int s_dev; };
struct inode { unsigned long i_ino; struct super_block *i_sb; unsigned short i_mode; };
struct file { struct path f_path; struct inode *f_inode; unsigned int f_mode, f_flags; };
struct linux_binprm { struct file *file; };
struct signal_struct { struct { int counter; } live; };
struct task_struct {
    int pid, tgid;
    __u64 start_boottime;
    struct task_struct *real_parent, *group_leader;
    struct signal_struct *signal;
};
struct pt_regs { unsigned long di, dx, r10, cs; };
struct sock_common {
    unsigned short skc_family;
    __be16 skc_dport;
    __be32 skc_daddr;
    struct { __u8 bytes[16]; } skc_v6_daddr;
};
struct sock { struct sock_common __sk_common; };
struct socket { short type; struct sock *sk; };
struct msghdr { void *msg_name; int msg_namelen; };
#pragma clang attribute pop

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, __u32);
    __type(value, __u32);
} target SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, struct component);
    __type(value, __u32);
} categories SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __uint(map_flags, BPF_F_MMAPABLE);
    __type(key, __u32);
    __type(value, __u64);
} drops SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4 * 1024 * 1024);
} events SEC(".maps");

static __always_inline int monitored(void) {
    const __u32 key = 0;
    const __u32 *uid = bpf_map_lookup_elem(&target, &key);
    return uid && *uid == (__u32)bpf_get_current_uid_gid();
}

static __always_inline void emit(struct event *e) {
    // Carry the cumulative number of failed submissions into the stream.
    // A permanently busy ring may never return control to the poll loop.
    const __u32 key = 0;
    __u64 *count = bpf_map_lookup_elem(&drops, &key);
    if (count) e->dropped = *count;
    if (bpf_ringbuf_output(&events, e, sizeof(*e), 0) && count)
        __sync_fetch_and_add(count, 1);
}

static __always_inline void process(struct event *e, __u32 kind,
                                    struct task_struct *task, struct task_struct *parent) {
    e->ts = bpf_ktime_get_ns();
    e->kind = kind;
    e->pid = task->tgid;
    e->start = task->group_leader->start_boottime;
    e->ppid = parent->tgid;
    e->pstart = parent->group_leader->start_boottime;
    e->cgroup = bpf_get_current_cgroup_id();
    bpf_get_current_comm(e->comm, sizeof(e->comm));
}

static __always_inline void current(struct event *e, __u32 kind) {
    struct task_struct *task = bpf_get_current_task_btf();
    process(e, kind, task, task->real_parent);
}

// Classify on the kernel side. Only the nearest matching dentry matters.
// Limit work even when a user constructs an exceptionally deep tree.
static __noinline __u32 classify(struct dentry *d) {
#pragma unroll
    for (int i = 0; i < 10; i++) {
        struct component key = {};
        __u32 n = d->d_name.len;
        if (i == 0 && n >= 4 && n <= 255) {
            char suffix[4];
            if (!bpf_probe_read_kernel(suffix, sizeof(suffix), d->d_name.name + n - 4) &&
                suffix[0] == '.' && suffix[1] == 'p' && suffix[2] == 't' && suffix[3] == 'h')
                return PERSISTENCE;
        }
        if (n < sizeof(key) && !bpf_probe_read_kernel(&key, n, d->d_name.name)) {
            __u32 *category = bpf_map_lookup_elem(&categories, &key);
            if (category) return *category;
        }
        struct dentry *parent = d->d_parent;
        if (parent == d) break;
        d = parent;
    }
    return OTHER;
}

static __always_inline void file_meta(struct event *e, struct file *file) {
    e->dev = file->f_inode->i_sb->s_dev;
    e->ino = file->f_inode->i_ino;
    e->category = classify(file->f_path.dentry);
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(on_fork, struct task_struct *parent, struct task_struct *child) {
    (void)ctx;
    if (child->pid == child->tgid && monitored()) {
        struct event e = {};
        process(&e, FORK, child, parent);
        emit(&e);
    }
    return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *task, int old_pid, struct linux_binprm *bprm) {
    (void)ctx; (void)old_pid;
    if (monitored()) {
        struct event e = {};
        process(&e, EXEC, task, task->real_parent);
        file_meta(&e, bprm->file);
        emit(&e);
    }
    return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(on_exit_group, struct task_struct *task) {
    (void)ctx;
    if (monitored() && !task->signal->live.counter) {
        struct event e = {};
        process(&e, EXIT, task, task->real_parent);
        emit(&e);
    }
    return 0;
}

SEC("fentry/security_file_open")
int BPF_PROG(on_open, struct file *file) {
    (void)ctx;
    if (!monitored() || (file->f_inode->i_mode & 0170000) != 0100000) return 0;
    unsigned int mode = file->f_mode;
    struct event e = {};
    current(&e, OPEN);
    file_meta(&e, file);
    if (mode & 1) emit(&e);  // FMODE_READ
    if ((mode & 2) || (file->f_flags & O_TRUNC)) {  // FMODE_WRITE or truncate on open
        e.kind = WRITE;
        emit(&e);
    }
    return 0;
}

// Only inspect the kernel's address copy. For connected sendmsg() without
// msg_name use the socket peer, including connections inherited across exec.
static __always_inline int network(struct socket *sock, void *name, int len, __u32 kind) {
    struct sock *sk = sock->sk;
    if (!sk || (sock->type != 1 && sock->type != 2)) return 0;
    __u16 family = sk->__sk_common.skc_family;
    if (family != 2 && family != 10) return 0;
    __be16 port = 0;
    __u8 a[16] = {};
    if (name) {
        struct { __u16 family; __be16 port; } header;
        if (len < (int)sizeof(header) || bpf_probe_read_kernel(&header, sizeof(header), name))
            return 0;
        family = header.family;
        port = header.port;
        if (family == 2) {
            if (len < 16 || bpf_probe_read_kernel(a, 4, name + 4)) return 0;
        } else if (family == 10) {
            if (len < 24 || bpf_probe_read_kernel(a, 16, name + 8)) return 0;
        } else return 0;
    } else if (kind == SENDMSG) {
        port = sk->__sk_common.skc_dport;
        if (family == 2) {
            __be32 addr = sk->__sk_common.skc_daddr;
            __builtin_memcpy(a, &addr, sizeof(addr));
        } else if (bpf_probe_read_kernel(a, sizeof(a), &sk->__sk_common.skc_v6_daddr))
            return 0;
    }
    if (!port || !(family == 2 ? external_ipv4(a) : external_ipv6(a))) return 0;
    struct event e = {};
    current(&e, kind);
    e.category = port == bpf_htons(53) ? DNS : sock->type == 1 ? TCP : UDP;
    emit(&e);
    return 0;
}

SEC("fentry/security_socket_connect")
int BPF_PROG(on_connect, struct socket *sock, void *address, int len) {
    (void)ctx;
    return monitored() ? network(sock, address, len, CONNECT) : 0;
}

SEC("fentry/security_socket_sendmsg")
int BPF_PROG(on_sendmsg, struct socket *sock, struct msghdr *msg) {
    (void)ctx;
    return monitored() ? network(sock, msg->msg_name, msg->msg_namelen, SENDMSG) : 0;
}

// Native x86-64 syscall ABI. Skip IA32 compatibility calls with overlapping IDs.
SEC("tp_btf/sys_enter")
int BPF_PROG(on_syscall, struct pt_regs *regs, long id) {
    (void)ctx;
    int kind;
    switch (id) {
    case __NR_memfd_create: kind = MEMFD; break;
    case __NR_execveat: kind = EXECVEAT; break;
    case __NR_ptrace: kind = PTRACE; break;
    case __NR_process_vm_writev: kind = VM_WRITEV; break;
    case __NR_io_uring_setup: kind = IO_URING; break;
    case __NR_init_module:
    case __NR_finit_module: kind = MODULE; break;
    case __NR_unshare:
        if (!(regs->di & CLONE_NEWUSER)) return 0;
        kind = USERNS;
        break;
    case __NR_mmap:
    case __NR_mprotect:
    case __NR_pkey_mprotect:
        kind = memory_kind(id, regs->dx, regs->r10);
        if (kind == NUM_KINDS) return 0;
        break;
    default: return 0;
    }
    if (regs->cs == 0x33 && monitored()) {
        struct event e = {};
        current(&e, kind);
        emit(&e);
    }
    return 0;
}
char LICENSE[] SEC("license") = "GPL";
