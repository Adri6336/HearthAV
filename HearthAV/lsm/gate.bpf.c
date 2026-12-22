// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <linux/errno.h>
#ifndef HEARTH_GATE_TEST
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#endif
#include "policy.h"

// CO-RE relocates each field against the running kernel's BTF.
#ifndef HEARTH_GATE_TEST
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to=record)
#endif
struct qstr { const unsigned char *name; };
struct inode;
struct dentry { struct qstr d_name; struct dentry *d_parent; struct inode *d_inode; };
struct vfsmount { struct dentry *mnt_root; };
struct mount {
    struct vfsmount mnt;
    struct dentry *mnt_mountpoint;
    struct mount *mnt_parent;
};
struct path { void *mnt; void *dentry; };
struct super_block { unsigned int s_dev; unsigned long s_magic; struct dentry *s_root; };
typedef struct { unsigned int val; } kuid_t;
struct inode { unsigned long i_ino; struct super_block *i_sb; unsigned short i_mode; kuid_t i_uid; };
struct btrfs_root___hearth { unsigned int anon_dev; };
struct btrfs_inode___hearth { struct btrfs_root___hearth *root; struct inode vfs_inode; };
struct file { struct path f_path; struct inode *f_inode; unsigned int f_mode, f_flags; };
struct mm_struct { struct file *exe_file; };
struct vm_area_struct { struct file *vm_file; };
struct user_namespace { int level; };
struct mnt_namespace { struct user_namespace *user_ns; };
struct nsproxy { struct mnt_namespace *mnt_ns; };
struct cred { kuid_t uid; struct user_namespace *user_ns; };
struct fs_struct { struct path root; };
struct task_struct {
    struct mm_struct *mm;
    struct fs_struct *fs;
    unsigned int ptrace;
    const struct cred *real_cred;
    const struct cred *cred;
    struct nsproxy *nsproxy;
};
struct linux_binprm { struct file *file; };
#ifndef HEARTH_GATE_TEST
#pragma clang attribute pop
extern int bpf_path_d_path(const struct path *path, char *buf, unsigned long buf__sz) __ksym __weak;
#endif

#ifndef BTRFS_SUPER_MAGIC
#define BTRFS_SUPER_MAGIC 0x9123683e
#endif

enum bpf_func_id___hearth {
    BPF_FUNC_loop___hearth = 181,
};

static __always_inline __u32 inode_dev_id(struct inode *inode) {
    if (!inode) return 0;
#ifndef HEARTH_GATE_TEST
    struct super_block *sb = BPF_CORE_READ(inode, i_sb);
    if (!sb) return 0;
    if (BPF_CORE_READ(sb, s_magic) == BTRFS_SUPER_MAGIC &&
        bpf_core_field_exists(struct btrfs_inode___hearth, vfs_inode) &&
        bpf_core_field_exists(struct btrfs_inode___hearth, root) &&
        bpf_core_field_exists(struct btrfs_root___hearth, anon_dev)) {
        struct btrfs_inode___hearth *bi =
            (void *)inode - bpf_core_field_offset(struct btrfs_inode___hearth, vfs_inode);
        __u32 anon = BPF_CORE_READ(bi, root, anon_dev);
        if (anon) return anon;
    }
    return BPF_CORE_READ(sb, s_dev);
#else
    struct super_block *sb = inode->i_sb;
    if (!sb) return 0;
    if (sb->s_magic == BTRFS_SUPER_MAGIC) {
        struct btrfs_inode___hearth *bi =
            (struct btrfs_inode___hearth *)((char *)inode -
                __builtin_offsetof(struct btrfs_inode___hearth, vfs_inode));
        if (bi->root && bi->root->anon_dev) return bi->root->anon_dev;
    }
    return sb->s_dev;
#endif
}

static __always_inline int in_child_userns(struct task_struct *task) {
#ifndef HEARTH_GATE_TEST
    if (bpf_core_field_exists(struct user_namespace, level)) {
        if (BPF_CORE_READ(task, cred, user_ns, level) > 0) return 1;
        if (BPF_CORE_READ(task, real_cred, user_ns, level) > 0) return 1;
        if (BPF_CORE_READ(task, nsproxy, mnt_ns, user_ns, level) > 0) return 1;
    }
    return 0;
#else
    if (!task) return 0;
    if (task->cred && task->cred->user_ns && task->cred->user_ns->level > 0) return 1;
    if (task->real_cred && task->real_cred->user_ns && task->real_cred->user_ns->level > 0) return 1;
    if (task->nsproxy && task->nsproxy->mnt_ns && task->nsproxy->mnt_ns->user_ns &&
        task->nsproxy->mnt_ns->user_ns->level > 0) return 1;
    return 0;
#endif
}

static __always_inline int is_subtree_bind(const struct path *path, struct inode *inode) {
    if (!path || !path->mnt || !inode) return 0;
#ifndef HEARTH_GATE_TEST
    struct dentry *mnt_root = BPF_CORE_READ((struct vfsmount *)path->mnt, mnt_root);
    struct dentry *s_root = BPF_CORE_READ(inode, i_sb, s_root);
    return mnt_root && s_root && mnt_root != s_root;
#else
    struct vfsmount *mnt = (struct vfsmount *)path->mnt;
    struct super_block *sb = inode->i_sb;
    return mnt->mnt_root && sb && sb->s_root && mnt->mnt_root != sb->s_root;
#endif
}

#define FMODE_READ 1
#define FMODE_WRITE 2
#define O_TRUNC 01000
#define PTRACE_MODE_ATTACH 0x02
#define PROT_READ 1
#define PROT_EXEC 4
#define PROT_WRITE 2
#define IFMT 0170000
#define IFREG 0100000
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, __u32);
    __type(value, struct policy);
} rules SEC(".maps");

// An attach syscall can succeed even if this kernel boot did not activate
// BPF LSM. Require both a file open and mmap from the loader before readiness.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __uint(map_flags, BPF_F_RDONLY);
    __type(key, __u32);
    __type(value, __u32);
} observed SEC(".maps");

#define PATH_BYTES 4096
#define NAME_BYTES 256
struct buffer { char bytes[PATH_BYTES + NAME_BYTES]; };
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __uint(map_flags, BPF_F_WRONLY);
    __type(key, __u32);
    __type(value, struct buffer);
} scratch SEC(".maps");

static __always_inline int interpreter(const struct policy *rule, struct buffer *buf) {
    struct task_struct *task = bpf_get_current_task_btf();
    struct mm_struct *mm = task->mm;
    if (!mm) return 0;
    struct file *image = mm->exe_file;
    if (!image) return 0;
    struct inode *inode = image->f_inode;
    __u64 ino = inode->i_ino;
    __u32 dev = inode_dev_id(inode);
#ifndef HEARTH_GATE_TEST
#pragma unroll
#endif
    for (int i = 0; i < INTERPRETERS; i++)
        if (rule->readers[i].ino == ino && rule->readers[i].dev == dev) return 1;
    // Keep covering a distribution upgrade at the same canonical path.
    // This also lets the service retain its links while reporting drift.
    long n = bpf_d_path(&image->f_path, buf->bytes, PATH_BYTES);
    if (n < 1) return 1;
    if (n > PREFIX_SIZE) return 0;
#ifndef HEARTH_GATE_TEST
#pragma unroll
#endif
    for (int i = 0; i < INTERPRETERS; i++) {
        for (int j = 0; j < PREFIX_SIZE; j++) {
            if (rule->readers[i].name[j] != buf->bytes[j]) break;
            if (!buf->bytes[j]) return 1;
        }
    }
    return 0;
}

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, SCOPE_COUNT);
    __uint(map_flags, BPF_F_MMAPABLE);
    __type(key, __u32);
    __type(value, __u64);
} denials SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, struct component);
    __type(value, __u32);
} names SEC(".maps");

static __always_inline int deny(__u32 scope) {
    __u64 *count = bpf_map_lookup_elem(&denials, &scope);
    if (count) __sync_fetch_and_add(count, 1);
    return -EACCES;
}

// A link source has no vfsmount argument. Check every ancestor name,
// conservatively including matching components outside the account home.
// For overlong paths also require the walk to reach the task's root mount.
// No incomplete walk confers trust, even for an approved application.
enum operation { READ_OPEN, WRITE_OPEN, EXECUTE, LINK, READER_ALIAS };
static __noinline int ancestry_ex(struct dentry *d, int op, int allow_sb_root) {
    for (int i = 0; i < 128; i++) {
        struct component name = {};
        if (!d || bpf_probe_read_kernel_str(&name, sizeof(name), d->d_name.name) < 1)
            return UNRESOLVED;
        const __u32 *zone = bpf_map_lookup_elem(&names, &name);
        if (zone) {
            if (op == LINK) return *zone;
            if ((op == EXECUTE || op == READER_ALIAS) && *zone == DOWNLOADS) return DOWNLOADS;
            if ((op == READ_OPEN || op == WRITE_OPEN) && *zone != DOWNLOADS &&
                (op == WRITE_OPEN || (*zone != DOCUMENTS && *zone != STARTUP))) return *zone;
        }
        struct dentry *parent = d->d_parent;
        if (parent == d) {
            if (op == LINK || op == READER_ALIAS || allow_sb_root) return OTHER;
            struct task_struct *task = bpf_get_current_task_btf();
            return task->fs && task->fs->root.dentry == d ? OTHER : UNRESOLVED;
        }
        d = parent;
    }
    return UNRESOLVED;
}

static __always_inline int ancestry(struct dentry *d, int op) {
    return ancestry_ex(d, op, 0);
}

struct cross_mount_ctx {
    struct dentry *d;
    struct vfsmount *cur_mnt;
    struct dentry *root_dentry;
    struct vfsmount *root_mnt;
    int op;
    int result;
};

static long cross_mount_step(__u32 idx, void *data) {
    (void)idx;
    struct cross_mount_ctx *st = data;
    struct dentry *d = st->d;
    struct vfsmount *cur_mnt = st->cur_mnt;
    struct component name = {};
#ifdef HEARTH_GATE_TEST
    const unsigned char *dname = d->d_name.name;
#else
    const unsigned char *dname = BPF_CORE_READ(d, d_name.name);
#endif
    if (!dname || bpf_probe_read_kernel_str(&name, sizeof(name), dname) < 1) {
        st->result = UNRESOLVED;
        return 1;
    }
    const __u32 *zone = bpf_map_lookup_elem(&names, &name);
    if (zone) {
        if (st->op == LINK) {
            st->result = *zone;
            return 1;
        }
        if (st->op == EXECUTE && *zone == DOWNLOADS) {
            st->result = DOWNLOADS;
            return 1;
        }
        if (st->op != EXECUTE && *zone != DOWNLOADS &&
            (st->op == WRITE_OPEN || (*zone != DOCUMENTS && *zone != STARTUP))) {
            st->result = *zone;
            return 1;
        }
    }
    if (d == st->root_dentry && cur_mnt == st->root_mnt) {
        st->result = OTHER;
        return 1;
    }
#ifdef HEARTH_GATE_TEST
    struct dentry *parent = d->d_parent;
    struct dentry *mnt_root = cur_mnt->mnt_root;
#else
    struct dentry *parent = BPF_CORE_READ(d, d_parent);
    struct dentry *mnt_root = BPF_CORE_READ(cur_mnt, mnt_root);
#endif
    if (!parent) {
        st->result = UNRESOLVED;
        return 1;
    }
    if (d == mnt_root || parent == d) {
        if (cur_mnt == st->root_mnt) {
            st->result = (d == st->root_dentry) ? OTHER : UNRESOLVED;
            return 1;
        }
#ifdef HEARTH_GATE_TEST
        struct mount *m = (struct mount *)((char *)cur_mnt - __builtin_offsetof(struct mount, mnt));
        struct mount *outer = m->mnt_parent;
        if (!outer || outer == m) {
            st->result = UNRESOLVED;
            return 1;
        }
        struct dentry *mp = m->mnt_mountpoint;
        if (!mp) {
            st->result = UNRESOLVED;
            return 1;
        }
        st->d = mp;
        st->cur_mnt = &outer->mnt;
#else
        struct mount *m = (void *)cur_mnt - bpf_core_field_offset(struct mount, mnt);
        struct mount *outer = BPF_CORE_READ(m, mnt_parent);
        if (!outer || outer == m) {
            st->result = UNRESOLVED;
            return 1;
        }
        struct dentry *mp = BPF_CORE_READ(m, mnt_mountpoint);
        if (!mp) {
            st->result = UNRESOLVED;
            return 1;
        }
        st->d = mp;
        st->cur_mnt = (struct vfsmount *)((void *)outer + bpf_core_field_offset(struct mount, mnt));
#endif
        return 0;
    }
    st->d = parent;
    return 0;
}

static __noinline int ancestry_cross_mount(struct dentry *d, struct vfsmount *cur_mnt, int op) {
    struct task_struct *task = bpf_get_current_task_btf();
    if (!task->fs) return UNRESOLVED;
    struct dentry *root_dentry = task->fs->root.dentry;
    struct vfsmount *root_mnt = task->fs->root.mnt;
    if (!d || !cur_mnt || !root_dentry || !root_mnt) return UNRESOLVED;
    struct cross_mount_ctx st = {
        .d = d,
        .cur_mnt = cur_mnt,
        .root_dentry = root_dentry,
        .root_mnt = root_mnt,
        .op = op,
        .result = UNRESOLVED,
    };
#ifdef HEARTH_GATE_TEST
    for (__u32 i = 0; i < 128; i++) {
        if (cross_mount_step(i, &st)) break;
    }
#else
    if (bpf_core_enum_value_exists(enum bpf_func_id___hearth, BPF_FUNC_loop___hearth)) {
        bpf_loop(128, cross_mount_step, &st, 0);
    } else {
#pragma clang loop unroll(disable)
        for (__u32 i = 0; i < 32; i++) {
            if (cross_mount_step(i, &st)) break;
        }
    }
#endif
    return st.result;
}

static __always_inline int unresolved_path(const struct path *path, int op) {
    struct task_struct *task = bpf_get_current_task_btf();
    if (!task->fs) return deny(UNRESOLVED);
    int scope;
    if (task->fs->root.mnt == path->mnt) {
        scope = ancestry(path->dentry, op);
    } else {
        scope = ancestry_cross_mount(path->dentry, path->mnt, op);
    }
    return scope == OTHER ? 0 : deny(scope);
}

static __always_inline __u32 image_rights(const struct policy *rule, struct task_struct *task) {
    struct mm_struct *mm = task->mm;
    if (!mm) return 0;
    struct file *image = mm->exe_file;
    if (!image) return 0;
    struct inode *inode = image->f_inode;
    return rights_for(rule, inode_dev_id(inode), inode->i_ino);
}

static __always_inline int enforce_scope(const struct policy *rule, int scope) {
    struct task_struct *task = bpf_get_current_task_btf();
    __u32 rights = task->ptrace ? 0 : image_rights(rule, task);
    int blocked = missing_scope(scope, rights);
    return blocked == OTHER ? 0 : deny(blocked);
}

// All hooks honor a prior denial. No userspace round trip or pathname watch.
enum action { OPEN, EXEC, PROTECT };
static __always_inline int restrict_path(struct file *file, int exec, __u32 probe,
                                          unsigned long prot) {
    __u32 key = 0;
    const struct policy *rule = bpf_map_lookup_elem(&rules, &key);
    if (!rule) return 0;
    if (probe && rule->loader == bpf_get_current_pid_tgid() >> 32) {
        __u32 *seen = bpf_map_lookup_elem(&observed, &key);
        if (seen) *seen |= probe;
    }
    if (rule->uid != (__u32)bpf_get_current_uid_gid()) return 0;
    // mmap_file really can receive NULL. A verifier may assume non-null BTF
    // arguments and prune direct pointer tests. Check a scalar copy before
    // any dereference and retain the trusted pointer for path helpers.
    int anonymous = 0;
    if (prot) {
        __u64 address;
        if (bpf_probe_read_kernel(&address, sizeof(address), &file))
            return deny(UNRESOLVED);
        anonymous = !address;
    }
    if (prot && rule->core && rule->grants[0].ino) {
        __u32 rights = image_rights(rule, bpf_get_current_task_btf());
        if (rights) {
            if (prot & PROT_WRITE) return deny(MAPPING);
            // A browser-only grant permits anonymous RX, including RW to RX.
            // A separate grant on the same inode always restores strict mode.
            if (anonymous || !file) {
                if (rights == SCOPE_BIT(BROWSER) && (prot & PROT_READ)) return 0;
                return deny(MAPPING);
            }
            struct inode *inode = file->f_inode;
            if (inode->i_uid.val || (inode->i_mode & (IFMT | 0022)) != IFREG)
                return deny(MAPPING);
        }
    }
    if (anonymous || !file) return 0;
    int writing = 0;
    if (!exec) {
        if ((file->f_inode->i_mode & IFMT) != IFREG) return 0;
        writing = (file->f_mode & FMODE_WRITE) || (file->f_flags & O_TRUNC);
        if (!(file->f_mode & FMODE_READ) && !(rule->core && writing)) return 0;
    }
    struct buffer *buf = bpf_map_lookup_elem(&scratch, &key);
    if (!buf) return deny(UNRESOLVED);
    long n;
    if (exec == PROTECT) {
        // file_mprotect cannot use the legacy bpf_d_path helper.
        n = bpf_ksym_exists(bpf_path_d_path) ?
            bpf_path_d_path(&file->f_path, buf->bytes, PATH_BYTES) : -ENAMETOOLONG;
    } else {
        n = bpf_d_path(&file->f_path, buf->bytes, PATH_BYTES);
    }
    if (n == -ENAMETOOLONG && (rule->core || exec == PROTECT)) {
        int op = exec ? EXECUTE : writing ? WRITE_OPEN : READ_OPEN;
        return unresolved_path(&file->f_path, op);
    }
    if (n < 1) return (exec || rule->core || interpreter(rule, buf)) ? deny(UNRESOLVED) : 0;
    int scope = classify(rule, buf->bytes, exec, writing);
    if (scope == OTHER) {
        struct task_struct *task = bpf_get_current_task_btf();
        if (in_child_userns(task) || is_subtree_bind(&file->f_path, file->f_inode)) {
            int op = exec ? EXECUTE : writing ? WRITE_OPEN : READ_OPEN;
            int alias = ancestry_ex((struct dentry *)file->f_path.dentry, op, 1);
            if (alias == UNRESOLVED) return deny(UNRESOLVED);
            if (alias != OTHER) {
                scope = alias;
            } else if (!exec && !rule->core && (file->f_mode & FMODE_READ) &&
                       ancestry_ex((struct dentry *)file->f_path.dentry, READER_ALIAS, 1) != OTHER) {
                scope = DOWNLOADS;
            }
        }
        if (scope == OTHER) return 0;
    }
    if (exec) return deny(scope);
    if (!rule->core) return interpreter(rule, buf) ? deny(scope) : 0;
    return enforce_scope(rule, scope);
}

SEC("lsm/file_open")
int BPF_PROG(hearth_open, struct file *file, int ret) {
    (void)ctx;
    if (ret) return ret;
    return restrict_path(file, OPEN, OBSERVED_OPEN, 0);
}

SEC("lsm/bprm_check_security")
int BPF_PROG(hearth_exec, struct linux_binprm *bprm, int ret) {
    (void)ctx;
    if (ret) return ret;
    return restrict_path(bprm->file, EXEC, 0, 0);
}

SEC("lsm/mmap_file")
int BPF_PROG(hearth_mmap, struct file *file, unsigned long reqprot,
             unsigned long prot, unsigned long flags, int ret) {
    (void)ctx; (void)reqprot; (void)flags;
    if (ret || !(prot & PROT_EXEC)) return ret;
    return restrict_path(file, EXEC, OBSERVED_MMAP, prot);
}

SEC("lsm/file_mprotect")
int BPF_PROG(hearth_mprotect, struct vm_area_struct *vma, unsigned long reqprot,
             unsigned long prot, int ret) {
    (void)ctx; (void)reqprot;
    if (ret || !(prot & PROT_EXEC)) return ret;
    return restrict_path(vma->vm_file, PROTECT, 0, prot);
}

SEC("lsm/ptrace_access_check")
int BPF_PROG(hearth_ptrace, struct task_struct *target, unsigned int mode, int ret) {
    (void)ctx;
    // Ordinary procfs metadata queries carry READ instead of ATTACH.
    if (ret || !(mode & PTRACE_MODE_ATTACH)) return ret;
    __u32 key = 0;
    const struct policy *rule = bpf_map_lookup_elem(&rules, &key);
    if (rule && rule->core && rule->grants[0].ino && rule->uid == target->real_cred->uid.val &&
        image_rights(rule, target)) return deny(PTRACE);
    return 0;
}

// path_* hooks supply a trusted parent path plus a locked dentry. The
// verifier only accepts a kernel path for bpf_d_path. Append the leaf into
// the extra space in the per-CPU buffer without manufacturing a path.
static __always_inline int mutation(const struct path *path, struct dentry *leaf, int link) {
    __u32 key = 0;
    const struct policy *rule = bpf_map_lookup_elem(&rules, &key);
    if (!rule || !rule->core || rule->uid != (__u32)bpf_get_current_uid_gid()) return 0;
    struct buffer *buf = bpf_map_lookup_elem(&scratch, &key);
    if (!buf) return deny(UNRESOLVED);
    long n = bpf_d_path((struct path *)path, buf->bytes, PATH_BYTES);
    if (n == -ENAMETOOLONG) {
        if (link) return deny(UNRESOLVED);
        return unresolved_path(path, WRITE_OPEN);
    }
    if (n < 1 || n > PATH_BYTES) return deny(UNRESOLVED);
    if (leaf) {
        buf->bytes[n - 1] = '/';
        if (bpf_probe_read_kernel_str(buf->bytes + n, NAME_BYTES, leaf->d_name.name) < 1)
            return deny(UNRESOLVED);
    }
    int scope = classify(rule, buf->bytes, 0, 1);
    if (link && (scope != OTHER || classify(rule, buf->bytes, 1, 0) != OTHER))
        return deny(HARDLINK);
    if (scope == OTHER) {
        struct inode *dir_inode = NULL;
#ifndef HEARTH_GATE_TEST
        dir_inode = BPF_CORE_READ((struct dentry *)path->dentry, d_inode);
#else
        if (path && path->dentry && path->mnt)
            dir_inode = ((struct dentry *)path->dentry)->d_inode;
#endif
        struct task_struct *task = bpf_get_current_task_btf();
        if (in_child_userns(task) || is_subtree_bind(path, dir_inode)) {
            struct dentry *target_d = leaf ? leaf : (struct dentry *)path->dentry;
            int alias = ancestry_ex(target_d, link ? LINK : WRITE_OPEN, 1);
            if (alias == UNRESOLVED) return deny(UNRESOLVED);
            if (alias != OTHER) {
                if (link) return deny(HARDLINK);
                return enforce_scope(rule, alias);
            }
        }
        return 0;
    }
    return enforce_scope(rule, scope);
}

SEC("lsm/path_truncate")
int BPF_PROG(hearth_truncate, const struct path *path, int ret) {
    (void)ctx;
    if (ret) return ret;
    return mutation(path, NULL, 0);
}

static __noinline int file_truncate_blocked(struct file *file) {
    __u32 key = 0;
    const struct policy *rule = bpf_map_lookup_elem(&rules, &key);
    if (!rule || !rule->core || rule->uid != (__u32)bpf_get_current_uid_gid()) return 0;
    // Legacy bpf_d_path() is not allowlisted for lsm/file_truncate in Linux.
    struct task_struct *task = bpf_get_current_task_btf();
    if (!task->fs) return deny(UNRESOLVED) != 0;
    int scope = (task->fs->root.mnt == file->f_path.mnt)
        ? ancestry(file->f_path.dentry, WRITE_OPEN)
        : ancestry_cross_mount(file->f_path.dentry, file->f_path.mnt, WRITE_OPEN);
    if (scope == UNRESOLVED) return deny(UNRESOLVED) != 0;
    if (scope != OTHER) return enforce_scope(rule, scope) != 0;
    return 0;
}

SEC("?lsm/file_truncate")
int BPF_PROG(hearth_file_truncate, struct file *file, int ret) {
    (void)ctx;
    if (ret) return ret;
    return file_truncate_blocked(file) ? -EACCES : 0;
}

SEC("lsm/path_unlink")
int BPF_PROG(hearth_unlink, const struct path *dir, struct dentry *dentry, int ret) {
    (void)ctx;
    if (ret) return ret;
    return mutation(dir, dentry, 0);
}

SEC("lsm/path_rmdir")
int BPF_PROG(hearth_rmdir, const struct path *dir, struct dentry *dentry, int ret) {
    (void)ctx;
    if (ret) return ret;
    return mutation(dir, dentry, 0);
}

SEC("lsm/path_rename")
int BPF_PROG(hearth_rename, const struct path *old_dir, struct dentry *old_dentry,
             const struct path *new_dir, struct dentry *new_dentry, unsigned int flags, int ret) {
    (void)ctx; (void)flags;
    if (ret) return ret;
    ret = mutation(old_dir, old_dentry, 0);
    if (ret) return ret;
    return mutation(new_dir, new_dentry, 0);
}

SEC("lsm/path_link")
int BPF_PROG(hearth_link, struct dentry *source, const struct path *dir,
             struct dentry *dest, int ret) {
    (void)ctx;
    if (ret) return ret;
    __u32 key = 0;
    const struct policy *rule = bpf_map_lookup_elem(&rules, &key);
    if (!rule || !rule->core || rule->uid != (__u32)bpf_get_current_uid_gid()) return 0;
    int scope = ancestry(source, LINK);
    if (scope != OTHER) return deny(scope == UNRESOLVED ? UNRESOLVED : HARDLINK);
    return mutation(dir, dest, 1);
}

static __always_inline int mount_blocked(void) {
    __u32 key = 0;
    const struct policy *rule = bpf_map_lookup_elem(&rules, &key);
    if (!rule || !rule->core || rule->uid != (__u32)bpf_get_current_uid_gid()) return 0;
    if (in_child_userns(bpf_get_current_task_btf())) return deny(UNRESOLVED);
    return 0;
}

SEC("lsm/sb_mount")
int BPF_PROG(hearth_sb_mount, const char *dev_name, const struct path *path,
             const char *type, unsigned long flags, void *data, int ret) {
    (void)ctx; (void)dev_name; (void)path; (void)type; (void)flags; (void)data;
    if (ret) return ret;
    return mount_blocked();
}

SEC("?lsm/move_mount")
int BPF_PROG(hearth_move_mount, const struct path *from_path,
             const struct path *to_path, int ret) {
    (void)ctx; (void)from_path; (void)to_path;
    if (ret) return ret;
    return mount_blocked();
}

char LICENSE[] SEC("license") = "GPL";
