// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <linux/fcntl.h>
#include <linux/magic.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "policy.h"

// Minimal CO-RE field projections. All kernel offsets are relocated from BTF.
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to=record)
struct qstr { unsigned int len; const unsigned char *name; };
struct dentry { struct dentry *d_parent; struct qstr d_name; struct inode *d_inode; };
struct vfsmount { struct dentry *mnt_root; };
struct mount {
    struct vfsmount mnt;
    struct dentry *mnt_mountpoint;
    struct mount *mnt_parent;
};
struct path { struct dentry *dentry; struct vfsmount *mnt; };
struct iattr { unsigned int ia_valid; };
struct super_block { unsigned int s_dev; unsigned long s_magic; };
struct inode {
    unsigned long i_ino;
    struct super_block *i_sb;
    unsigned short i_mode;
    unsigned int i_generation;
    struct { unsigned int val; } i_uid;
};
struct btrfs_root___hearth { unsigned int anon_dev; };
struct btrfs_inode___hearth { struct btrfs_root___hearth *root; struct inode vfs_inode; };
struct file { struct path f_path; struct inode *f_inode; unsigned int f_mode, f_flags; };
struct linux_binprm { struct file *file; };
struct signal_struct { struct { int counter; } live; };
struct mm_struct { struct file *exe_file; };
struct task_struct {
    struct mm_struct *mm;
    int pid, tgid;
    __u64 start_boottime;
    struct task_struct *real_parent, *group_leader;
    struct signal_struct *signal;
};
struct pt_regs { unsigned long di, dx, r10, cs; };
struct kernel_clone_args { __u64 flags; };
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
    __type(value, struct settings);
} target SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, __u32);
    __type(value, struct btrfs_layout);
} btrfs_layout SEC(".maps");

#ifndef BTRFS_SUPER_MAGIC
#define BTRFS_SUPER_MAGIC 0x9123683e
#endif

enum bpf_func_id___hearth {
    BPF_FUNC_loop___hearth = 181,
};

static __noinline __u32 inode_dev_id(struct inode *inode) {
    if (!inode) return 0;
    struct super_block *sb = BPF_CORE_READ(inode, i_sb);
    if (!sb) return 0;
    __u32 s_dev = BPF_CORE_READ(sb, s_dev);
    if (BPF_CORE_READ(sb, s_magic) != BTRFS_SUPER_MAGIC) return s_dev;
    __u32 zero = 0;
    const struct btrfs_layout *cfg = bpf_map_lookup_elem(&btrfs_layout, &zero);
    if (cfg && cfg->valid) {
        if (cfg->vfs_inode_off < 65536 &&
            cfg->root_off < 65536 &&
            cfg->anon_dev_off < 65536) {
            struct inode *in_ptr = inode;
            __u64 inode_addr = 0;
            if (!bpf_probe_read_kernel(&inode_addr, sizeof(inode_addr), &in_ptr) &&
                inode_addr > cfg->vfs_inode_off) {
                __u64 bi_addr = inode_addr - cfg->vfs_inode_off;
                __u64 root_ptr = 0;
                if (!bpf_probe_read_kernel(&root_ptr, sizeof(root_ptr),
                                           (const void *)(unsigned long)(bi_addr + cfg->root_off)) &&
                    root_ptr) {
                    __u32 anon = 0;
                    if (!bpf_probe_read_kernel(&anon, sizeof(anon),
                                               (const void *)(unsigned long)(root_ptr + cfg->anon_dev_off)) &&
                        anon) {
                        return anon;
                    }
                }
            }
        }
        return s_dev;
    }
    if (bpf_core_field_exists(struct btrfs_inode___hearth, vfs_inode) &&
        bpf_core_field_exists(struct btrfs_inode___hearth, root) &&
        bpf_core_field_exists(struct btrfs_root___hearth, anon_dev)) {
        struct btrfs_inode___hearth *bi =
            (void *)inode - bpf_core_field_offset(struct btrfs_inode___hearth, vfs_inode);
        __u32 anon = BPF_CORE_READ(bi, root, anon_dev);
        if (anon) return anon;
    }
    return s_dev;
}

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 128);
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

struct file_key { __u64 ino; __u32 dev, generation; };
struct process_key { __u64 start; __u32 pid, reserved; };
struct hint { __u64 ts, producer; };

// Both LRU maps are telemetry hints only. They never authorize access.
// Include the inode generation where supported and a process start time
// so a recycled PID cannot acquire a previous task's copy context.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(map_flags, BPF_F_RDONLY);
    __uint(max_entries, 8192);
    __type(key, struct file_key);
    __type(value, struct hint);
} origins SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(map_flags, BPF_F_RDONLY);
    __uint(max_entries, 4096);
    __type(key, struct process_key);
    __type(value, __u64);
} inputs SEC(".maps");

static __always_inline int monitored(void) {
    const __u32 key = 0;
    const struct settings *cfg = bpf_map_lookup_elem(&target, &key);
    return cfg && cfg->uid == (__u32)bpf_get_current_uid_gid();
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

static __noinline __u32 component_label(const unsigned char *name, __u64 n) {
    struct component key = {};
    if (n >= sizeof(key) || bpf_probe_read_kernel(&key, n, name)) return UNKNOWN;
    __u32 *value = bpf_map_lookup_elem(&categories, &key);
    return value ? *value : UNKNOWN;
}

static __always_inline __u32 label(struct dentry *d) {
    return component_label(d->d_name.name, d->d_name.len);
}

static __noinline int interpreter(struct dentry *d) {
    __u32 tag = label(d);
    if (tag == INTERPRETER_NAME || tag == FISH) return 1;
    struct component name = {};
    __u32 n = d->d_name.len;
    return n < sizeof(name) && !bpf_probe_read_kernel(&name, n, d->d_name.name) &&
           versioned_interpreter(&name);
}

static __always_inline int anchored_id(__u64 ino, __u32 dev, const struct anchor *root) {
    // Combine both differences before branching. Two short-circuit branches
    // per anchor make verification of a 256-component path very expensive.
    return !((ino ^ root->ino) | (dev ^ root->dev));
}

static __always_inline __u32 label_core(struct dentry *d) {
    return component_label(BPF_CORE_READ(d, d_name.name), BPF_CORE_READ(d, d_name.len));
}

// A bind mount may start midway through a filesystem. At its vfsmount
// root, switch to the covering dentry in the caller's namespace. Use
// explicit CO-RE reads for pointers derived from the enclosing mount.
// This works even if the loader cannot search a private home directory.
static __noinline __u32 mounted_folder(struct vfsmount *vfs) {
    const __u32 key = 0;
    const struct settings *cfg = bpf_map_lookup_elem(&target, &key);
    if (!vfs || !cfg) return OTHER;
    struct mount *m = (void *)vfs - bpf_core_field_offset(struct mount, mnt);
    struct mount *outer = BPF_CORE_READ(m, mnt_parent);
    if (!outer || outer == m) return OTHER;
    struct dentry *top = BPF_CORE_READ(m, mnt_mountpoint);
    struct dentry *parent = BPF_CORE_READ(top, d_parent);
    struct inode *node = BPF_CORE_READ(parent, d_inode);
    if (BPF_CORE_READ(node, i_ino) == cfg->home.ino &&
        inode_dev_id(node) == cfg->home.dev) {
        __u32 tag = component_label(BPF_CORE_READ(top, d_name.name),
                                    BPF_CORE_READ(top, d_name.len));
        if (tag == DOCS) return DOCUMENT;
        if (tag == INBOX) return DOWNLOAD;
    }
    return OTHER;
}

static __noinline int site_file(struct dentry *leaf) {
    if (label(leaf->d_parent) != PYTHON_SITE) return 0;
    if (label(leaf) == PYTHON_HOOK) return 1;
    __u32 n = leaf->d_name.len;
    char suffix[4];
    return n >= 4 && n <= 255 &&
           !bpf_probe_read_kernel(suffix, 4, leaf->d_name.name + n - 4) &&
           suffix[0] == '.' && suffix[1] == 'p' && suffix[2] == 't' && suffix[3] == 'h';
}

enum walk_hit {
    WALK_NONE = 0,
    WALK_MOUNT_ROOT,
    WALK_HOME,
    WALK_DOCUMENT,
    WALK_DOWNLOAD,
    WALK_ETC,
    WALK_SPOOL,
    WALK_USR,
};

struct classify_walk_ctx {
    struct dentry *top;
    struct dentry *second;
    struct dentry *third;
    struct dentry *fourth;
    struct dentry *root;
    const struct settings *cfg;
    __u32 hit;
    __u32 steps;
};

static long classify_walk_step(__u32 idx, void *data) {
    (void)idx;
    struct classify_walk_ctx *st = data;
    struct dentry *top = st->top;
    if (!top) return 1;
    if (top == st->root) {
        st->hit = WALK_MOUNT_ROOT;
        return 1;
    }
    struct dentry *parent = BPF_CORE_READ(top, d_parent);
    if (!parent || parent == top) return 1;
    struct inode *node = BPF_CORE_READ(parent, d_inode);
    if (!node) return 1;
    __u64 ino = BPF_CORE_READ(node, i_ino);
    if (!ino) return 1; // Unset optional anchors have inode zero.
    const struct settings *cfg = st->cfg;
    int ino_hit = (ino == cfg->home.ino) | (ino == cfg->documents.ino) |
                  (ino == cfg->downloads.ino) | (ino == cfg->dedicated.ino) |
                  (ino == cfg->etc.ino) | (ino == cfg->spool.ino) |
                  (ino == cfg->usr.ino);
    if (ino_hit) {
        __u32 dev = inode_dev_id(node);
        if (anchored_id(ino, dev, &cfg->home)) {
            st->hit = WALK_HOME;
            return 1;
        }
        if (anchored_id(ino, dev, &cfg->documents)) {
            st->hit = WALK_DOCUMENT;
            return 1;
        }
        if (anchored_id(ino, dev, &cfg->downloads) || anchored_id(ino, dev, &cfg->dedicated)) {
            st->hit = WALK_DOWNLOAD;
            return 1;
        }
        if (anchored_id(ino, dev, &cfg->etc)) {
            st->hit = WALK_ETC;
            return 1;
        }
        if (anchored_id(ino, dev, &cfg->spool)) {
            st->hit = WALK_SPOOL;
            return 1;
        }
        if (anchored_id(ino, dev, &cfg->usr)) {
            st->hit = WALK_USR;
            return 1;
        }
    }
    st->fourth = st->third;
    st->third = st->second;
    st->second = top;
    st->top = parent;
    st->steps++;
    return 0;
}

// Ascend to a pinned inode first. An inner name cannot hide Documents,
// and a similarly named directory in a source tree cannot create an alert.
static __noinline __u32 classify(struct dentry *leaf, struct vfsmount *mnt) {
    const __u32 key = 0;
    const struct settings *cfg = bpf_map_lookup_elem(&target, &key);
    if (!cfg || !leaf) return OTHER;
    struct dentry *leaf_ptr = leaf;
    struct dentry *top = 0;
    if (bpf_probe_read_kernel(&top, sizeof(top), &leaf_ptr) || !top) return OTHER;
    struct dentry *root = mnt ? BPF_CORE_READ(mnt, mnt_root) : 0;
    struct classify_walk_ctx st = {
        .top = top,
        .second = top,
        .third = top,
        .fourth = top,
        .root = root,
        .cfg = cfg,
        .hit = WALK_NONE,
        .steps = 0,
    };
    if (bpf_core_enum_value_exists(enum bpf_func_id___hearth, BPF_FUNC_loop___hearth)) {
        bpf_loop(256, classify_walk_step, &st, 0);
    } else {
#pragma clang loop unroll(disable)
        for (__u32 i = 0; i < 64; i++) {
            if (classify_walk_step(i, &st)) break;
        }
    }
    switch (st.hit) {
    case WALK_MOUNT_ROOT:
        return mounted_folder(mnt);
    case WALK_HOME: {
        __u32 first = label_core(st.top), next = label_core(st.second);
        __u32 l3 = st.steps >= 2 ? label_core(st.third) : UNKNOWN;
        __u32 l4 = st.steps >= 3 ? label_core(st.fourth) : UNKNOWN;
        if (first == LOCAL_DIR && next == SHARE_DIR && st.steps >= 3) {
            __u32 local = local_class(l3, l4);
            if (local) return local;
        }
        // Only the one- and two-component rules require exact depth.
        int depth = st.steps == 0 ? 1 : st.steps == 1 ? 2 : 3;
        __u32 category = home_class_ex(first, next, l3, l4, label(leaf), depth);
        if (category) return category;
        return site_file(leaf) ? PERSISTENCE : OTHER;
    }
    case WALK_DOCUMENT:
        return DOCUMENT;
    case WALK_DOWNLOAD:
        return DOWNLOAD;
    case WALK_ETC:
        return etc_class(label_core(st.top), st.steps == 0);
    case WALK_SPOOL:
        return label_core(st.top) == CRON ? PERSISTENCE : OTHER;
    case WALK_USR:
        return site_file(leaf) ? PERSISTENCE : OTHER;
    default:
        return OTHER;
    }
}

static __always_inline int recent(__u64 ts, __u64 then, __u64 seconds) {
    return ts >= then && ts - then <= seconds * 1000000000ULL;
}

static __always_inline int source(__u32 tag) {
    return tag == SOURCE || tag == FIREFOX || tag == CHROMIUM;
}

static __noinline int origin_writer(struct event *e) {
    struct component key = {};
    __builtin_memcpy(key.bytes, e->comm, sizeof(e->comm));
    __u32 *value = bpf_map_lookup_elem(&categories, &key);
    if (value && source(*value)) return 1;
    struct task_struct *task = bpf_get_current_task_btf();
    struct file *image = task->mm->exe_file;
    return image && source(label(image->f_path.dentry));
}

static __always_inline void metadata(struct event *e, struct inode *inode) {
    e->ino = inode->i_ino;
    e->dev = inode_dev_id(inode);
}

// Ordinary writes by a downloader or soon after a tainted read update a
// bounded inode hint without emitting a record for every cache operation.
// The next reader sees the hint even after a rename or through a hard link.
static __noinline void provenance(struct event *e, struct inode *inode, int read, int write) {
    struct file_key key = {e->ino, e->dev, inode->i_generation};
    struct process_key task = {e->start, e->pid, 0};
    struct hint mark = {.ts=e->ts};
    int remember = e->category == DOWNLOAD;
    int cache = e->category == CACHE_DATA;
    if (cache) e->category = OTHER;
    // Keep credential reads visible even if their inode is also marked.
    if (read && !remember && (e->kind == EXEC || e->category != CREDENTIAL)) {
        struct hint *hit = bpf_map_lookup_elem(&origins, &key);
        if (hit && recent(e->ts, hit->ts, 900) && (e->kind == EXEC || e->start != hit->producer))
            e->category = DOWNLOAD;
    }
    if (read && e->category == DOWNLOAD)
        bpf_map_update_elem(&inputs, &task, &e->ts, BPF_ANY);
    if (write && !e->category) {
        __u64 *input = bpf_map_lookup_elem(&inputs, &task);
        if (input && recent(e->ts, *input, 10)) remember = 1;
        else if (!cache && origin_writer(e)) {
            remember = 1;
            mark.producer = e->start;
        }
    }
    if (remember) bpf_map_update_elem(&origins, &key, &mark, BPF_ANY);
}

static __noinline int memfd_image(struct file *file) {
    struct dentry *d = file->f_path.dentry;
    unsigned long magic = file->f_inode->i_sb->s_magic;
    if ((magic != TMPFS_MAGIC && magic != HUGETLBFS_MAGIC) || d != d->d_parent) return 0;
    char prefix[6];
    return !bpf_probe_read_kernel(prefix, sizeof(prefix), d->d_name.name) && memfd_name(prefix);
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(on_fork, struct task_struct *parent, struct task_struct *child) {
    (void)ctx;
    if (child->pid == child->tgid && monitored()) {
        struct event e = {};
        process(&e, FORK, child, parent);
        struct process_key from = {e.pstart, e.ppid, 0}, to = {e.start, e.pid, 0};
        __u64 *input = bpf_map_lookup_elem(&inputs, &from);
        if (input && recent(e.ts, *input, 10)) {
            __u64 ts = *input;
            bpf_map_update_elem(&inputs, &to, &ts, BPF_ANY);
        }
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
        struct file *file = bprm->file;
        struct inode *inode = file->f_inode;
        metadata(&e, inode);
        if (memfd_image(file)) e.category = MEMFD_EXEC;
        else {
            e.category = read_class(classify(file->f_path.dentry, file->f_path.mnt));
            provenance(&e, inode, 1, 0);
            e.category = image_class(e.category, inode->i_uid.val, inode->i_mode);
            if (e.category == OTHER && interpreter(file->f_path.dentry))
                e.category = INTERPRETER;
        }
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
        struct process_key key = {e.start, e.pid, 0};
        bpf_map_delete_elem(&inputs, &key);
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
    int read = mode & 1;                            // FMODE_READ
    int write = (mode & 2) || (file->f_flags & O_TRUNC); // FMODE_WRITE or truncation
    metadata(&e, file->f_inode);
    __u32 location = classify(file->f_path.dentry, file->f_path.mnt);
    e.category = read_class(location);
    provenance(&e, file->f_inode, read, write);
    if (e.category == OTHER) return 0;
    if (read) emit(&e);
    if (write) {
        // A moved download opened read-write in Documents still counts
        // toward the write burst as well as the origin of the read.
        if (location != OTHER && location != CACHE_DATA) e.category = change_class(location);
        e.kind = WRITE;
        emit(&e);
    }
    return 0;
}

static __noinline void mutation(struct dentry *d, struct inode *inode, __u32 kind, struct vfsmount *mnt) {
    if (!inode || (inode->i_mode & 0170000) != 0100000) return;
    __u32 category = change_class(classify(d, mnt));
    if (category == OTHER || category == CACHE_DATA) return;
    struct event e = {};
    current(&e, kind);
    metadata(&e, inode);
    e.category = category;
    if (kind == RENAME && category == DOWNLOAD) provenance(&e, inode, 0, 1);
    emit(&e);
}

static __always_inline void rename_entries(struct dentry *old, struct dentry *dest,
                                           struct vfsmount *from, struct vfsmount *to) {
    struct inode *node = old->d_inode;
    mutation(old, node, RENAME, from);
    // An overwrite can affect two distinct inodes. The receiver deduplicates
    // repeated observations of the same document by (device, inode).
    struct inode *replaced = dest->d_inode;
    mutation(dest, replaced ? replaced : node, RENAME, to);
}

SEC("fentry/security_path_unlink")
int BPF_PROG(on_path_unlink, struct path *dir, struct dentry *d) {
    (void)ctx;
    if (monitored()) mutation(d, d->d_inode, UNLINK, dir->mnt);
    return 0;
}

SEC("fentry/security_path_rename")
int BPF_PROG(on_path_rename, struct path *from, struct dentry *old,
             struct path *to, struct dentry *dest) {
    (void)ctx;
    if (monitored()) rename_entries(old, dest, from->mnt, to->mnt);
    return 0;
}

SEC("fentry/security_path_truncate")
int BPF_PROG(on_path_truncate, struct path *path) {
    (void)ctx;
    if (monitored()) mutation(path->dentry, path->dentry->d_inode, TRUNCATE, path->mnt);
    return 0;
}

SEC("fentry/security_file_truncate")
int BPF_PROG(on_file_truncate, struct file *file) {
    (void)ctx;
    if (monitored()) mutation(file->f_path.dentry, file->f_inode, TRUNCATE, file->f_path.mnt);
    return 0;
}

// On builds without the path hooks, retain dentry and inode-anchor
// coverage. These hooks have no mount pointer.
SEC("fentry/security_inode_unlink")
int BPF_PROG(on_inode_unlink, struct inode *dir, struct dentry *d) {
    (void)ctx; (void)dir;
    if (monitored()) mutation(d, d->d_inode, UNLINK, 0);
    return 0;
}

SEC("fentry/security_inode_rename")
int BPF_PROG(on_inode_rename, struct inode *from, struct dentry *old,
             struct inode *to, struct dentry *dest) {
    (void)ctx; (void)from; (void)to;
    if (monitored()) rename_entries(old, dest, 0, 0);
    return 0;
}

static __always_inline int resized(struct dentry *d, struct iattr *attr) {
    if ((attr->ia_valid & 8) && monitored()) // ATTR_SIZE
        mutation(d, d->d_inode, TRUNCATE, 0);
    return 0;
}

SEC("fentry/security_inode_setattr")
int BPF_PROG(on_setattr, void *idmap, struct dentry *d, struct iattr *attr) {
    (void)ctx; (void)idmap;
    return resized(d, attr);
}

SEC("fentry/security_inode_setattr")
int BPF_PROG(on_old_setattr, struct dentry *d, struct iattr *attr) {
    (void)ctx;
    return resized(d, attr);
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
    // Ignore caller-supplied msg_name on established TCP sockets (skc_dport != 0);
    // only unconnected TCP (e.g., MSG_FASTOPEN) honors msg_name.
    if (kind == SENDMSG && (sock->type & 15) == 1 && sk->__sk_common.skc_dport != 0) {
        name = NULL;
        len = 0;
    }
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
    int category = socket_class(family == 10, a, bpf_ntohs(port), sock->type == 1);
    if (!category) return 0;
    struct event e = {};
    current(&e, kind);
    e.category = category;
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

// clone and clone3 both use kernel_clone. Inspect the kernel's own flags
// after copy-in so a later userspace edit cannot change this observation.
SEC("fentry/kernel_clone")
int BPF_PROG(on_clone, struct kernel_clone_args *args) {
    (void)ctx;
    if ((args->flags & CLONE_NEWUSER) && monitored()) {
        struct event e = {};
        current(&e, USERNS);
        emit(&e);
    }
    return 0;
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
