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
#ifndef BTRFS_FIRST_FREE_OBJECTID
#define BTRFS_FIRST_FREE_OBJECTID 256ULL
#endif
#ifndef OVERLAYFS_SUPER_MAGIC
#define OVERLAYFS_SUPER_MAGIC 0x794c7630
#endif
#ifndef FUSE_SUPER_MAGIC
#define FUSE_SUPER_MAGIC 0x65735546
#endif
#ifndef MS_REMOUNT
#define MS_REMOUNT 32UL
#endif
#ifndef MS_BIND
#define MS_BIND 4096UL
#endif
#ifndef MS_MOVE
#define MS_MOVE 8192UL
#endif
#ifndef MS_UNBINDABLE
#define MS_UNBINDABLE (1UL << 17)
#endif
#ifndef MS_PRIVATE
#define MS_PRIVATE (1UL << 18)
#endif
#ifndef MS_SLAVE
#define MS_SLAVE (1UL << 19)
#endif
#ifndef MS_SHARED
#define MS_SHARED (1UL << 20)
#endif
#define MS_PROPAGATION (MS_SHARED | MS_PRIVATE | MS_SLAVE | MS_UNBINDABLE)

enum bpf_func_id___hearth {
    BPF_FUNC_loop___hearth = 181,
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, __u32);
    __type(value, struct btrfs_layout);
} btrfs_layout SEC(".maps");

#ifdef __bpf__
#define HEARTH_BPF_GLOBAL __noinline
#else
#define HEARTH_BPF_GLOBAL static __noinline
#endif

static __noinline __u32 inode_dev_id(struct inode *inode) {
    if (!inode) return 0;
#ifndef HEARTH_GATE_TEST
    struct super_block *sb = BPF_CORE_READ(inode, i_sb);
    if (!sb) return 0;
    __u32 s_dev = BPF_CORE_READ(sb, s_dev);
    if (BPF_CORE_READ(sb, s_magic) != BTRFS_SUPER_MAGIC) return s_dev;
#else
    struct super_block *sb = inode->i_sb;
    if (!sb) return 0;
    __u32 s_dev = sb->s_dev;
    if (sb->s_magic != BTRFS_SUPER_MAGIC) return s_dev;
#endif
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
#ifndef HEARTH_GATE_TEST
    if (bpf_core_field_exists(struct btrfs_inode___hearth, vfs_inode) &&
        bpf_core_field_exists(struct btrfs_inode___hearth, root) &&
        bpf_core_field_exists(struct btrfs_root___hearth, anon_dev)) {
        struct btrfs_inode___hearth *bi =
            (void *)inode - bpf_core_field_offset(struct btrfs_inode___hearth, vfs_inode);
        __u32 anon = BPF_CORE_READ(bi, root, anon_dev);
        if (anon) return anon;
    }
#else
    {
        struct btrfs_inode___hearth *bi =
            (struct btrfs_inode___hearth *)((char *)inode -
                __builtin_offsetof(struct btrfs_inode___hearth, vfs_inode));
        if (bi->root && bi->root->anon_dev) return bi->root->anon_dev;
    }
#endif
    return s_dev;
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

static __always_inline int is_subtree_bind(const struct path *path, struct inode *inode, __u32 uid) {
    if (!path || !path->mnt || !inode) return 0;
#ifndef HEARTH_GATE_TEST
    struct dentry *mnt_root = BPF_CORE_READ((struct vfsmount *)path->mnt, mnt_root);
    struct super_block *sb = BPF_CORE_READ(inode, i_sb);
    struct dentry *s_root = sb ? BPF_CORE_READ(sb, s_root) : NULL;
    if (!mnt_root || !s_root || mnt_root == s_root) return 0;
    struct inode *mnt_inode = BPF_CORE_READ(mnt_root, d_inode);
    if (!mnt_inode) return 0;
    __u32 mnt_uid = BPF_CORE_READ(mnt_inode, i_uid.val);
    if (mnt_uid == 0 || mnt_uid != uid) return 0;
    if (BPF_CORE_READ(sb, s_magic) == BTRFS_SUPER_MAGIC &&
        BPF_CORE_READ(mnt_inode, i_ino) == BTRFS_FIRST_FREE_OBJECTID)
        return 0;
    return 1;
#else
    struct vfsmount *mnt = (struct vfsmount *)path->mnt;
    struct super_block *sb = inode->i_sb;
    if (!mnt->mnt_root || !sb || !sb->s_root || mnt->mnt_root == sb->s_root) return 0;
    struct inode *mnt_inode = mnt->mnt_root->d_inode;
    if (!mnt_inode) return 0;
    __u32 mnt_uid = mnt_inode->i_uid.val;
    if (mnt_uid == 0 || mnt_uid != uid) return 0;
    if (sb->s_magic == BTRFS_SUPER_MAGIC &&
        mnt_inode->i_ino == BTRFS_FIRST_FREE_OBJECTID)
        return 0;
    return 1;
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

static __noinline int interpreter(const struct policy *rule, struct buffer *buf) {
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
    __uint(max_entries, 128);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, struct component);
    __type(value, __u32);
} names SEC(".maps");

static __always_inline int deny(__u32 scope) {
    __u64 *count = bpf_map_lookup_elem(&denials, &scope);
    if (count) __sync_fetch_and_add(count, 1);
    return -EACCES;
}

#ifndef STATE_SECRET_COMPONENT
#define STATE_SECRET_COMPONENT 0x103
#endif

// A link source has no vfsmount argument. Check every ancestor name,
// conservatively including matching components outside the account home.
// For overlong paths also require the walk to reach the task's root mount.
// No incomplete walk confers trust, even for an approved application.
enum operation { READ_OPEN, WRITE_OPEN, EXECUTE, LINK, READER_ALIAS };
HEARTH_BPF_GLOBAL int gate_classify_scratch(int exec, int writing) {
    __u32 key = 0;
    const struct policy *rule = bpf_map_lookup_elem(&rules, &key);
    const struct buffer *buf = bpf_map_lookup_elem(&scratch, &key);
    if (!rule || !buf) return UNRESOLVED;
    return classify(rule, buf->bytes, exec, writing);
}

struct ancestry_ctx {
    struct dentry *d;
    struct dentry *root_dentry;
    int op;
    int allow_sb_root;
    int result;
};

static long ancestry_step(__u32 idx, void *data) {
    (void)idx;
    struct ancestry_ctx *st = data;
    struct dentry *d = st->d;
    struct component name = {};
#ifdef HEARTH_GATE_TEST
    const unsigned char *dname = d ? d->d_name.name : NULL;
#else
    const unsigned char *dname = d ? BPF_CORE_READ(d, d_name.name) : NULL;
#endif
    if (!d || !dname || bpf_probe_read_kernel_str(&name, sizeof(name), dname) < 1) {
        st->result = UNRESOLVED;
        return 1;
    }
    const __u32 *zone = bpf_map_lookup_elem(&names, &name);
    if (zone) {
        if (*zone == STATE_SECRET_COMPONENT) {
            struct component pname = {};
#ifdef HEARTH_GATE_TEST
            struct dentry *par = d->d_parent;
            const unsigned char *pdname = par ? par->d_name.name : NULL;
#else
            struct dentry *par = BPF_CORE_READ(d, d_parent);
            const unsigned char *pdname = par ? BPF_CORE_READ(par, d_name.name) : NULL;
#endif
            if (par && par != d && pdname &&
                bpf_probe_read_kernel_str(&pname, sizeof(pname), pdname) >= 1 &&
                EXACT(pname.name, "state")) {
                if (st->op == LINK || st->op == READ_OPEN || st->op == WRITE_OPEN) {
                    st->result = STARTUP;
                    return 1;
                }
            }
        } else {
            if (st->op == LINK) {
                st->result = *zone;
                return 1;
            }
            if ((st->op == EXECUTE || st->op == READER_ALIAS) && *zone == DOWNLOADS) {
                st->result = DOWNLOADS;
                return 1;
            }
            if ((st->op == READ_OPEN || st->op == WRITE_OPEN) && *zone != DOWNLOADS &&
                (st->op == WRITE_OPEN || (*zone != DOCUMENTS && *zone != STARTUP))) {
                st->result = *zone;
                return 1;
            }
        }
    }
#ifdef HEARTH_GATE_TEST
    struct dentry *parent = d->d_parent;
#else
    struct dentry *parent = BPF_CORE_READ(d, d_parent);
#endif
    if (!parent) {
        st->result = UNRESOLVED;
        return 1;
    }
    if (parent == d) {
        if (st->op == LINK || st->op == READER_ALIAS || st->allow_sb_root) {
            st->result = OTHER;
            return 1;
        }
        st->result = (st->root_dentry && st->root_dentry == d) ? OTHER : UNRESOLVED;
        return 1;
    }
    st->d = parent;
    return 0;
}

static __noinline int ancestry_ex(struct dentry *d, int op, int allow_sb_root) {
    struct task_struct *task = bpf_get_current_task_btf();
#ifdef HEARTH_GATE_TEST
    struct dentry *cur = d;
    struct dentry *root_dentry = task->fs ? task->fs->root.dentry : NULL;
#else
    struct dentry *cur = NULL;
    struct dentry *d_ptr = d;
    if (d && bpf_probe_read_kernel(&cur, sizeof(cur), &d_ptr)) return UNRESOLVED;
    struct dentry *root_dentry = task->fs ? BPF_CORE_READ(task->fs, root.dentry) : NULL;
#endif
    struct ancestry_ctx st = {
        .d = cur,
        .root_dentry = root_dentry,
        .op = op,
        .allow_sb_root = allow_sb_root,
        .result = UNRESOLVED,
    };
#ifdef HEARTH_GATE_TEST
    for (__u32 i = 0; i < 128; i++) {
        if (ancestry_step(i, &st)) break;
    }
#else
    if (bpf_core_enum_value_exists(enum bpf_func_id___hearth, BPF_FUNC_loop___hearth)) {
        bpf_loop(128, ancestry_step, &st, 0);
    } else {
#pragma clang loop unroll(disable)
        for (__u32 i = 0; i < 32; i++) {
            if (ancestry_step(i, &st)) break;
        }
    }
#endif
    return st.result;
}

static __always_inline int ancestry(struct dentry *d, int op) {
    return ancestry_ex(d, op, 0);
}

#define ALIAS_OTHER 0
#define ALIAS_UNRESOLVED (-1)

struct home_alias_ctx {
    const struct policy *rule;
    struct dentry *c0, *c1, *c2, *c3, *c4;
    int found_home;
    int reached_root;
    int failed;
    int depth;
};

static long resolve_home_step(__u32 idx, void *data) {
    struct home_alias_ctx *st = data;
    struct dentry *c0 = st->c0;
    if (!c0) {
        st->failed = 1;
        return 1;
    }
#ifndef HEARTH_GATE_TEST
    struct dentry *parent = BPF_CORE_READ(c0, d_parent);
#else
    struct dentry *parent = c0->d_parent;
#endif
    if (!parent) {
        st->failed = 1;
        return 1;
    }
    if (parent == c0) {
        st->reached_root = 1;
        return 1;
    }
#ifndef HEARTH_GATE_TEST
    struct inode *pnode = BPF_CORE_READ(parent, d_inode);
    __u64 pino = pnode ? BPF_CORE_READ(pnode, i_ino) : 0;
#else
    struct inode *pnode = parent->d_inode;
    __u64 pino = pnode ? pnode->i_ino : 0;
#endif
    const struct policy *rule = st->rule;
    if (pnode && pino == rule->home_ino && inode_dev_id(pnode) == rule->home_dev) {
        st->found_home = 1;
        st->depth = (int)idx + 1;
        return 1;
    }
    st->c4 = st->c3;
    st->c3 = st->c2;
    st->c2 = st->c1;
    st->c1 = c0;
    st->c0 = parent;
    return 0;
}

static __noinline int resolve_home_alias(const struct policy *rule, struct dentry *d,
                                         struct buffer *buf) {
    if (!rule || !d || !buf || !rule->home_ino) return ALIAS_UNRESOLVED;
#ifndef HEARTH_GATE_TEST
    struct dentry *cur = NULL;
    struct dentry *d_ptr = d;
    if (bpf_probe_read_kernel(&cur, sizeof(cur), &d_ptr) || !cur) return ALIAS_UNRESOLVED;
#else
    struct dentry *cur = d;
#endif
    struct home_alias_ctx st = {
        .rule = rule,
        .c0 = cur,
    };
#ifdef HEARTH_GATE_TEST
    for (__u32 i = 0; i < 128; i++) {
        if (resolve_home_step(i, &st)) break;
    }
#else
    if (bpf_core_enum_value_exists(enum bpf_func_id___hearth, BPF_FUNC_loop___hearth)) {
        bpf_loop(128, resolve_home_step, &st, 0);
    } else {
#pragma clang loop unroll(disable)
        for (__u32 i = 0; i < 32; i++) {
            if (resolve_home_step(i, &st)) break;
        }
    }
#endif
    if (st.failed) return ALIAS_UNRESOLVED;
    if (!st.found_home) return st.reached_root ? ALIAS_OTHER : ALIAS_UNRESOLVED;
    __u32 pos = rule->home_len;
    if (!pos || pos >= HOME_SIZE) return ALIAS_UNRESOLVED;
    __builtin_memcpy(buf->bytes, rule->home, HOME_SIZE);
    struct dentry *parts[5] = {st.c0, st.c1, st.c2, st.c3, st.c4};
#ifndef HEARTH_GATE_TEST
#pragma clang loop unroll(disable)
#endif
    for (int k = 0; k < 5; k++) {
        struct dentry *part = parts[k];
        if (!part) break;
        pos &= 0xfff;
        if (pos > PATH_BYTES - NAME_BYTES - 8) return ALIAS_UNRESOLVED;
        if (k > 0) buf->bytes[pos++] = '/';
        pos &= 0xfff;
        if (pos > PATH_BYTES - NAME_BYTES - 8) return ALIAS_UNRESOLVED;
#ifndef HEARTH_GATE_TEST
        const unsigned char *dname = BPF_CORE_READ(part, d_name.name);
#else
        const unsigned char *dname = part->d_name.name;
#endif
        if (!dname) return ALIAS_UNRESOLVED;
        long r = bpf_probe_read_kernel_str(buf->bytes + pos, NAME_BYTES, dname);
        if (r < 2 || r > NAME_BYTES) return ALIAS_UNRESOLVED;
        pos += (__u32)(r - 1);
    }
    if (st.depth > 5) {
        pos &= 0xfff;
        if (pos > PATH_BYTES - 4) return ALIAS_UNRESOLVED;
        buf->bytes[pos++] = '/';
        buf->bytes[pos++] = 'x';
        buf->bytes[pos] = '\0';
    }
    return (int)pos;
}

HEARTH_BPF_GLOBAL int gate_mount_source_protected(__u32 len) {
    __u32 key = 0;
    struct buffer *buf = bpf_map_lookup_elem(&scratch, &key);
    if (!buf) return 1;
    if (TREE(buf->bytes, "/tmp") || TREE(buf->bytes, "/var/tmp") ||
        TREE(buf->bytes, "/dev/shm"))
        return 0;
    if (gate_classify_scratch(1, 0) != OTHER || gate_classify_scratch(0, 1) != OTHER) return 1;
    len &= 0xfff;
    if (!len || len > PATH_BYTES - 4) return 1;
    if (buf->bytes[len - 1] != '/') buf->bytes[len++] = '/';
    buf->bytes[len++] = 'x';
    buf->bytes[len] = '\0';
    if (gate_classify_scratch(1, 0) != OTHER || gate_classify_scratch(0, 1) != OTHER) return 1;
    return 0;
}

HEARTH_BPF_GLOBAL int gate_noncanonical_mount_path(__u32 len) {
    __u32 key = 0;
    const struct buffer *buf = bpf_map_lookup_elem(&scratch, &key);
    if (!buf || !len || len > 512 || buf->bytes[0] != '/') return 1;
#ifndef HEARTH_GATE_TEST
#pragma clang loop unroll(disable)
#endif
    for (__u32 i = 0; i < 512; i++) {
        if (i >= len) break;
        char c = buf->bytes[i];
        if (c == '/') {
            char next = buf->bytes[i + 1];
            if (next == '/') return 1;
            if (next == '.') {
                char third = buf->bytes[i + 2];
                if (third == '/' || third == '\0') return 1;
                if (third == '.' && (buf->bytes[i + 3] == '/' || buf->bytes[i + 3] == '\0'))
                    return 1;
            }
        }
    }
    return 0;
}

static __always_inline int safe_userns_fstype(const char s[16]) {
    switch (s[0]) {
    case 't': return s[1]=='m' && s[2]=='p' && s[3]=='f' && s[4]=='s' && !s[5];
    case 'p': return s[1]=='r' && s[2]=='o' && s[3]=='c' && !s[4];
    case 's': return s[1]=='y' && s[2]=='s' && s[3]=='f' && s[4]=='s' && !s[5];
    case 'd':
        if (s[1]=='e' && s[2]=='v' && s[3]=='p' && s[4]=='t' && s[5]=='s' && !s[6]) return 1;
        return s[1]=='e' && s[2]=='v' && s[3]=='t' && s[4]=='m' && s[5]=='p' &&
               s[6]=='f' && s[7]=='s' && !s[8];
    case 'm': return s[1]=='q' && s[2]=='u' && s[3]=='e' && s[4]=='u' && s[5]=='e' && !s[6];
    case 'r': return s[1]=='a' && s[2]=='m' && s[3]=='f' && s[4]=='s' && !s[5];
    case 'c': return s[1]=='g' && s[2]=='r' && s[3]=='o' && s[4]=='u' && s[5]=='p' && s[6]=='2' && !s[7];
    case 'n': return s[1]=='s' && s[2]=='f' && s[3]=='s' && !s[4];
    default:
        return 0;
    }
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
        if (*zone == STATE_SECRET_COMPONENT) {
            struct component pname = {};
#ifdef HEARTH_GATE_TEST
            struct dentry *par = d->d_parent;
            const unsigned char *pdname = par ? par->d_name.name : NULL;
#else
            struct dentry *par = BPF_CORE_READ(d, d_parent);
            const unsigned char *pdname = par ? BPF_CORE_READ(par, d_name.name) : NULL;
#endif
            if (par && par != d && pdname &&
                bpf_probe_read_kernel_str(&pname, sizeof(pname), pdname) >= 1 &&
                EXACT(pname.name, "state")) {
                if (st->op == LINK || st->op == READ_OPEN || st->op == WRITE_OPEN) {
                    st->result = STARTUP;
                    return 1;
                }
            }
        } else {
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

static __noinline int alias_unresolved_scope(const struct policy *rule, const struct path *path,
                                              struct dentry *target_d, struct inode *inode,
                                              int op, struct buffer *buf) {
    if (!rule || !path || !target_d || !buf) return UNRESOLVED;
    if (!inode) {
#ifndef HEARTH_GATE_TEST
        inode = BPF_CORE_READ((struct dentry *)path->dentry, d_inode);
#else
        if (path->dentry && path->mnt)
            inode = ((struct dentry *)path->dentry)->d_inode;
#endif
    }
    struct task_struct *task = bpf_get_current_task_btf();
    if (!in_child_userns(task) && !is_subtree_bind(path, inode, rule->uid))
        return OTHER;
    int alias = resolve_home_alias(rule, target_d, buf);
    if (alias == ALIAS_UNRESOLVED) return UNRESOLVED;
    if (alias > 0)
        return gate_classify_scratch(op == EXECUTE, op == WRITE_OPEN);
    return OTHER;
}

static __always_inline int unresolved_path(const struct policy *rule, const struct path *path,
                                          struct dentry *leaf, int op, struct buffer *buf) {
    struct task_struct *task = bpf_get_current_task_btf();
    if (!task->fs) return deny(UNRESOLVED);
    struct dentry *target_d = leaf ? leaf : (struct dentry *)path->dentry;
    int scope = alias_unresolved_scope(rule, path, target_d, NULL, op, buf);
    if (scope != OTHER) return deny(scope);
    if (task->fs->root.mnt == path->mnt) {
        scope = ancestry(target_d, op);
    } else {
        scope = ancestry_cross_mount(target_d, path->mnt, op);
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
        return unresolved_path(rule, &file->f_path, NULL, op, buf);
    }
    if (n < 1) return (exec || rule->core || interpreter(rule, buf)) ? deny(UNRESOLVED) : 0;
    int alias_checked = 0;
reclassify_path:;
    int scope = gate_classify_scratch(exec, writing);
    if (scope == OTHER) {
        if (!alias_checked) {
            alias_checked = 1;
            struct task_struct *task = bpf_get_current_task_btf();
            if (in_child_userns(task) || is_subtree_bind(&file->f_path, file->f_inode, rule->uid)) {
                int alias = resolve_home_alias(rule, (struct dentry *)file->f_path.dentry, buf);
                if (alias == ALIAS_UNRESOLVED) return deny(UNRESOLVED);
                if (alias > 0) goto reclassify_path;
            }
        }
        return 0;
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
        return unresolved_path(rule, path, leaf, WRITE_OPEN, buf);
    }
    if (n < 1 || n > PATH_BYTES) return deny(UNRESOLVED);
    if (leaf) {
        buf->bytes[n - 1] = '/';
        if (bpf_probe_read_kernel_str(buf->bytes + n, NAME_BYTES, leaf->d_name.name) < 1)
            return deny(UNRESOLVED);
    }
    int alias_checked = 0;
reclassify_mut:;
    int scope = gate_classify_scratch(0, 1);
    if (link && (scope != OTHER || gate_classify_scratch(1, 0) != OTHER))
        return deny(HARDLINK);
    if (scope == OTHER) {
        if (!alias_checked) {
            alias_checked = 1;
            struct inode *dir_inode = NULL;
#ifndef HEARTH_GATE_TEST
            dir_inode = BPF_CORE_READ((struct dentry *)path->dentry, d_inode);
#else
            if (path && path->dentry && path->mnt)
                dir_inode = ((struct dentry *)path->dentry)->d_inode;
#endif
            struct task_struct *task = bpf_get_current_task_btf();
            if (in_child_userns(task) || is_subtree_bind(path, dir_inode, rule->uid)) {
                struct dentry *target_d = leaf ? leaf : (struct dentry *)path->dentry;
                int alias = resolve_home_alias(rule, target_d, buf);
                if (alias == ALIAS_UNRESOLVED) return deny(UNRESOLVED);
                if (alias > 0) goto reclassify_mut;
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
    struct buffer *buf = bpf_map_lookup_elem(&scratch, &key);
    if (!buf) return deny(UNRESOLVED) != 0;
    int alias_scope = alias_unresolved_scope(rule, &file->f_path, (struct dentry *)file->f_path.dentry,
                                             file->f_inode, WRITE_OPEN, buf);
    if (alias_scope == UNRESOLVED) return deny(UNRESOLVED) != 0;
    if (alias_scope != OTHER) return enforce_scope(rule, alias_scope) != 0;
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

SEC("lsm/sb_mount")
int BPF_PROG(hearth_sb_mount, const char *dev_name, const struct path *path,
             const char *type, unsigned long flags, void *data, int ret) {
    (void)ctx; (void)path; (void)data;
    if (ret) return ret;
    __u32 key = 0;
    const struct policy *rule = bpf_map_lookup_elem(&rules, &key);
    if (!rule || !rule->core || rule->uid != (__u32)bpf_get_current_uid_gid()) return 0;
    if (!in_child_userns(bpf_get_current_task_btf())) return 0;
    if (flags & MS_REMOUNT) return 0;
    if (flags & MS_BIND) goto check_source;
    if (flags & MS_PROPAGATION) return 0;
    if (flags & MS_MOVE) goto check_source;
    char fstype[16] = {};
    if (!type || bpf_probe_read_kernel_str(fstype, sizeof(fstype), type) < 2)
        return deny(UNRESOLVED);
    return safe_userns_fstype(fstype) ? 0 : deny(UNRESOLVED);
check_source:;
    struct buffer *buf = bpf_map_lookup_elem(&scratch, &key);
    if (!buf || !dev_name) return deny(UNRESOLVED);
    long r = bpf_probe_read_kernel_str(buf->bytes, PATH_BYTES - 4, dev_name);
    if (r < 2 || r > PATH_BYTES - 4) return deny(UNRESOLVED);
    __u32 len = (__u32)(r - 1);
    if (gate_noncanonical_mount_path(len)) return deny(UNRESOLVED);
    return gate_mount_source_protected(len) ? deny(UNRESOLVED) : 0;
}

SEC("?lsm/move_mount")
int BPF_PROG(hearth_move_mount, const struct path *from_path,
             const struct path *to_path, int ret) {
    (void)ctx; (void)to_path;
    if (ret) return ret;
    __u32 key = 0;
    const struct policy *rule = bpf_map_lookup_elem(&rules, &key);
    if (!rule || !rule->core || rule->uid != (__u32)bpf_get_current_uid_gid()) return 0;
    if (!in_child_userns(bpf_get_current_task_btf())) return 0;
    if (!from_path) return deny(UNRESOLVED);
#ifndef HEARTH_GATE_TEST
    struct dentry *from_d = BPF_CORE_READ(from_path, dentry);
    struct inode *from_inode = from_d ? BPF_CORE_READ(from_d, d_inode) : NULL;
    unsigned long magic = from_inode ? BPF_CORE_READ(from_inode, i_sb, s_magic) : 0;
#else
    struct dentry *from_d = (struct dentry *)from_path->dentry;
    struct inode *from_inode = from_d ? from_d->d_inode : NULL;
    unsigned long magic = (from_inode && from_inode->i_sb) ? from_inode->i_sb->s_magic : 0;
#endif
    if (!from_d) return deny(UNRESOLVED);
    if (magic == OVERLAYFS_SUPER_MAGIC || magic == FUSE_SUPER_MAGIC) return deny(UNRESOLVED);
    struct buffer *buf = bpf_map_lookup_elem(&scratch, &key);
    if (!buf) return deny(UNRESOLVED);
    int alias = resolve_home_alias(rule, from_d, buf);
    if (alias == ALIAS_UNRESOLVED) return deny(UNRESOLVED);
    if (alias > 0 && gate_mount_source_protected((__u32)alias))
        return deny(UNRESOLVED);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
