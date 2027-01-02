// SPDX-License-Identifier: GPL-2.0-only
// Derived from ../../lsm/gate.bpf.c. No entry in rules means observe only.
#define HEARTH_UNIFIED_GATE
#include "include/gate_policy.h"
#ifndef HEARTH_MANAGED_GATE_TEST
#include "include/isolation.h"
#endif
extern int bpf_path_d_path(const struct path *path, char *buf, unsigned long buf__sz) __ksym __weak;
// The kfunc predates verifier trust in vma->vm_file. Mirror the kernel's
// BTF trust declaration for a CO-RE existence check only. Never cast the VMA
// to this type or construct a replacement pointer for the path helper.
struct vm_area_struct__safe_trusted_or_null { struct file *vm_file; };
#define FMODE_READ 1
#define FMODE_WRITE 2
#define PTRACE_MODE_ATTACH 0x02
#define IFMT 0170000
#define IFREG 0100000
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

#ifdef HEARTH_MANAGED_GATE_TEST
static int btrfs_layout;
static __always_inline __u32 inode_dev_id(struct inode *inode) {
    if (!inode || !inode->i_sb) return 0;
    __u32 s_dev = inode->i_sb->s_dev;
    if (inode->i_sb->s_magic != BTRFS_SUPER_MAGIC) return s_dev;
    __u32 zero = 0;
    const struct btrfs_layout *cfg = bpf_map_lookup_elem(&btrfs_layout, &zero);
    return inode_dev_id_btrfs(inode, cfg, s_dev);
}
#endif

CONFIG(rules,__u32,struct policy,64);
_Static_assert(sizeof(struct policy)==1072 && __builtin_offsetof(struct policy,grants)==784 &&
               __builtin_offsetof(struct policy,restorer)==1040 &&
               __builtin_offsetof(struct policy,home_ino)==1056, "file policy ABI");
_Static_assert(sizeof(struct identity)==80 && __builtin_offsetof(struct policy,readers)==144, "reader ABI");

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

#ifdef __bpf__
#define HEARTH_BPF_GLOBAL __noinline
#else
#define HEARTH_BPF_GLOBAL static __noinline
#endif

static __noinline int check_interpreter(const struct policy *rule, struct buffer *buf) {
    struct task_struct *task = bpf_get_current_task_btf();
    struct mm_struct *mm = task->mm;
    if (!mm) return 0;
    struct file *image = mm->exe_file;
    if (!image) return 0;
    struct inode *inode = image->f_inode;
    if (reader_identity(rule, inode_dev_id(inode), inode->i_ino)) return 1;
    // Keep covering a distribution upgrade at the same canonical path.
    // This also lets the service retain its links while reporting drift.
    long n = bpf_d_path(&image->f_path, buf->bytes, PATH_BYTES);
    if (n < 1) return 1;
    if (n > PREFIX_SIZE) return 0;
    // Compare zero-padded names in fixed words. Nested variable-length
    // string walks at every classifier exit exceed the verifier budget.
    __u32 name[PREFIX_SIZE / sizeof(__u32)] = {};
    if (bpf_probe_read_kernel_str(name, sizeof(name), buf->bytes) != n) return 1;
#pragma unroll
    for (int i = 0; i < INTERPRETERS; i++) {
        __u32 diff = 0;
        // Keep each comparison bounded without spilling all eight names
        // onto the BPF stack shared with the denial telemetry path.
#pragma clang loop unroll(disable)
        for (unsigned j = 0; j < PREFIX_SIZE / sizeof(__u32); j++) {
            __u32 word;
            __builtin_memcpy(&word, rule->readers[i].name + j * sizeof(word), sizeof(word));
            diff |= word ^ name[j];
        }
        if (!diff) return 1;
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
    __type(key, struct gate_component);
    __type(value, __u32);
} names SEC(".maps");

static __always_inline int deny(__u32 scope) {
    __u64 *count = bpf_map_lookup_elem(&denials, &scope);
    if (count) __sync_fetch_and_add(count, 1);
    return refuse(WRITE,FILE_POLICY);
}

// A link source has no vfsmount argument. Check every ancestor name,
// conservatively including matching components outside the account home.
// For overlong paths also require the walk to reach the task's root mount.
// No incomplete walk confers trust, even for an approved application.
enum operation { READ_OPEN, WRITE_OPEN, EXECUTE, LINK, READER_ALIAS };
// Special entries in the frozen names map. Never use these as counter keys.
#define HELD_COMPONENT 0x101
#define VOLATILE_COMPONENT 0x102
#define STATE_SECRET_COMPONENT 0x103
HEARTH_BPF_GLOBAL int gate_classify_scratch(__u32 uid, int exec, int writing, int reading) {
    const struct policy *rule = bpf_map_lookup_elem(&rules, &uid);
    __u32 key = 0;
    const struct buffer *buf = bpf_map_lookup_elem(&scratch, &key);
    if (!rule || !buf) return UNRESOLVED;
    return classify_access(rule, buf->bytes, exec, writing, reading);
}

HEARTH_BPF_GLOBAL int gate_scratch_is_quarantine(__u32 uid) {
    const struct policy *rule = bpf_map_lookup_elem(&rules, &uid);
    __u32 key = 0;
    const struct buffer *buf = bpf_map_lookup_elem(&scratch, &key);
    if (!rule || !buf) return 0;
    return is_quarantine_path(rule, buf->bytes);
}

struct ancestry_ctx {
    struct dentry *d;
    struct dentry *root_dentry;
    int op;
    int managed;
    int allow_sb_root;
    int result;
};

static long ancestry_step(__u32 idx, void *data) {
    (void)idx;
    struct ancestry_ctx *st = data;
    struct dentry *d = st->d;
    struct gate_component name = {};
#ifdef HEARTH_MANAGED_GATE_TEST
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
#ifdef HEARTH_MANAGED_GATE_TEST
            struct dentry *sp = d->d_parent;
            const unsigned char *spname = (sp && sp != d) ? sp->d_name.name : NULL;
#else
            struct dentry *sp = BPF_CORE_READ(d, d_parent);
            const unsigned char *spname = (sp && sp != d) ? BPF_CORE_READ(sp, d_name.name) : NULL;
#endif
            char pname[8] = {};
            if (spname && bpf_probe_read_kernel_str(pname, sizeof(pname), spname) == 6 &&
                EXACT(pname, "state")) {
                st->result = GATE_STARTUP;
                return 1;
            }
        } else if (*zone == HELD_COMPONENT || *zone == VOLATILE_COMPONENT) {
            if (st->op == WRITE_OPEN && *zone == HELD_COMPONENT && EXACT(name.name, "quarantine")) {
                st->result = GATE_STARTUP;
                return 1;
            }
            if (st->managed && (st->op == EXECUTE ||
                (*zone == HELD_COMPONENT && (st->op == LINK || st->op == READER_ALIAS)))) {
                st->result = DOWNLOADS;
                return 1;
            }
        } else {
            if (st->op == LINK) {
                st->result = *zone;
                return 1;
            }
            if ((st->op == EXECUTE || st->op == READER_ALIAS) &&
                *zone == DOWNLOADS) {
                st->result = DOWNLOADS;
                return 1;
            }
            if ((st->op == READ_OPEN || st->op == WRITE_OPEN) && *zone != DOWNLOADS &&
                (st->op == WRITE_OPEN || (*zone != DOCUMENTS && *zone != GATE_STARTUP))) {
                st->result = *zone;
                return 1;
            }
        }
    }
#ifdef HEARTH_MANAGED_GATE_TEST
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

static __noinline int ancestry_ex(struct dentry *d, int op, int managed, int allow_sb_root) {
    struct task_struct *task = bpf_get_current_task_btf();
#ifdef HEARTH_MANAGED_GATE_TEST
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
        .managed = managed,
        .allow_sb_root = allow_sb_root,
        .result = UNRESOLVED,
    };
#ifdef HEARTH_MANAGED_GATE_TEST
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

static __always_inline int ancestry(struct dentry *d, int op, int managed) {
    return ancestry_ex(d, op, managed, 0);
}

static __always_inline int in_child_userns(struct task_struct *task) {
#ifdef __bpf__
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
#ifdef __bpf__
    struct dentry *mnt_root = BPF_CORE_READ(path->mnt, mnt_root);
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
    struct super_block *sb = inode->i_sb;
    struct dentry *mnt_root = path->mnt->mnt_root;
    if (!mnt_root || !sb || !sb->s_root || mnt_root == sb->s_root) return 0;
    struct inode *mnt_inode = mnt_root->d_inode;
    if (!mnt_inode) return 0;
    __u32 mnt_uid = mnt_inode->i_uid.val;
    if (mnt_uid == 0 || mnt_uid != uid) return 0;
    if (sb->s_magic == BTRFS_SUPER_MAGIC &&
        mnt_inode->i_ino == BTRFS_FIRST_FREE_OBJECTID)
        return 0;
    return 1;
#endif
}

#define ALIAS_OTHER 0
#define ALIAS_UNRESOLVED (-1)
#define ALIAS_DOWNLOADS (-2)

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
#ifdef __bpf__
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
#ifdef __bpf__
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

// Walk underlying dentry ancestry until encountering the enrolled user's pinned
// home anchor (rule->home_ino, rule->home_dev), then reconstruct the canonical
// home-relative path into buf->bytes so classify_access() evaluates exact scope
// boundaries (never false-positiving on /usr/lib64/firefox, /usr/bin/gh, or
// ~/src/systemd/unit.c). Returns >0 (reconstructed path len) on home match,
// ALIAS_OTHER (0), ALIAS_DOWNLOADS (-2), or ALIAS_UNRESOLVED (-1).
static __noinline int resolve_home_alias(const struct policy *rule, struct dentry *d,
                                         struct buffer *buf, int op) {
    if (!rule || !d || !buf || !rule->home_ino) return ALIAS_UNRESOLVED;
    int managed = managed_readers(rule);
#ifdef __bpf__
    struct dentry *cur = NULL;
    struct dentry *d_ptr = d;
    if (bpf_probe_read_kernel(&cur, sizeof(cur), &d_ptr) || !cur) return ALIAS_UNRESOLVED;
    unsigned long magic = BPF_CORE_READ(cur, d_inode, i_sb, s_magic);
    if (magic == OVERLAYFS_SUPER_MAGIC || magic == FUSE_SUPER_MAGIC) return ALIAS_UNRESOLVED;
#else
    struct dentry *cur = d;
    unsigned long magic = (cur->d_inode && cur->d_inode->i_sb) ? cur->d_inode->i_sb->s_magic : 0;
    if (magic == OVERLAYFS_SUPER_MAGIC || magic == FUSE_SUPER_MAGIC) return ALIAS_UNRESOLVED;
#endif
    struct home_alias_ctx st = {
        .rule = rule,
        .c0 = cur,
    };
#ifdef HEARTH_MANAGED_GATE_TEST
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
    if (!st.found_home) {
        if (!st.reached_root) return ALIAS_UNRESOLVED;
        if (managed && st.c1) {
            char n1[16] = {};
            char n2[16] = {};
            struct dentry *c1 = st.c1;
            struct dentry *c2 = st.c2;
#ifdef __bpf__
            const unsigned char *s1 = BPF_CORE_READ(c1, d_name.name);
            const unsigned char *s2 = c2 ? BPF_CORE_READ(c2, d_name.name) : NULL;
#else
            const unsigned char *s1 = c1->d_name.name;
            const unsigned char *s2 = c2 ? c2->d_name.name : NULL;
#endif
            if (s1 && bpf_probe_read_kernel_str(n1, sizeof(n1), s1) > 1) {
                if (s2) (void)bpf_probe_read_kernel_str(n2, sizeof(n2), s2);
                if (op == EXECUTE || op == READER_ALIAS || op == LINK) {
                    if (EXACT(n1, "media") || (EXACT(n1, "run") && EXACT(n2, "media")))
                        return ALIAS_DOWNLOADS;
                }
                if (op == EXECUTE) {
                    if (EXACT(n1, "tmp") ||
                        (EXACT(n1, "var") && EXACT(n2, "tmp")) ||
                        (EXACT(n1, "dev") && EXACT(n2, "shm")))
                        return ALIAS_DOWNLOADS;
                }
            }
        }
        return ALIAS_OTHER;
    }
    __u32 pos = rule->home_len;
    if (!pos || pos >= HOME_SIZE) return ALIAS_UNRESOLVED;
    __builtin_memcpy(buf->bytes, rule->home, HOME_SIZE);
    struct dentry *parts[5] = {st.c0, st.c1, st.c2, st.c3, st.c4};
#pragma clang loop unroll(disable)
    for (int k = 0; k < 5; k++) {
        struct dentry *part = parts[k];
        if (!part) break;
        pos &= 0xfff;
        if (pos > PATH_BYTES - NAME_BYTES - 8) return ALIAS_UNRESOLVED;
        if (k > 0) buf->bytes[pos++] = '/';
        pos &= 0xfff;
        if (pos > PATH_BYTES - NAME_BYTES - 8) return ALIAS_UNRESOLVED;
#ifdef __bpf__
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

HEARTH_BPF_GLOBAL int gate_mount_source_protected(__u32 uid, __u32 len) {
    __u32 key = 0;
    struct buffer *buf = bpf_map_lookup_elem(&scratch, &key);
    if (!buf) return 1;
    // Never reject benign sandbox bind mounts of /tmp, /var/tmp, or /dev/shm
    // (used by Flatpak/bwrap, Steam pressure-vessel, Chrome, and Podman).
    if (TREE(buf->bytes, "/tmp") || TREE(buf->bytes, "/var/tmp") ||
        TREE(buf->bytes, "/dev/shm"))
        return 0;
    if (gate_classify_scratch(uid, 1, 0, 1) != OTHER ||
        gate_classify_scratch(uid, 0, 1, 1) != OTHER)
        return 1;
    len &= 0xfff;
    if (!len || len > PATH_BYTES - 4) return 1;
    if (buf->bytes[len - 1] != '/') buf->bytes[len++] = '/';
    buf->bytes[len++] = 'x';
    buf->bytes[len] = '\0';
    if (gate_classify_scratch(uid, 1, 0, 1) != OTHER ||
        gate_classify_scratch(uid, 0, 1, 1) != OTHER)
        return 1;
    return 0;
}

HEARTH_BPF_GLOBAL int gate_noncanonical_mount_path(__u32 len) {
    __u32 key = 0;
    const struct buffer *buf = bpf_map_lookup_elem(&scratch, &key);
    if (!buf || !len || len > 512 || buf->bytes[0] != '/') return 1;
#pragma clang loop unroll(disable)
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
    int managed;
    int result;
};

static long cross_mount_step(__u32 idx, void *data) {
    (void)idx;
    struct cross_mount_ctx *st = data;
    struct dentry *d = st->d;
    struct vfsmount *cur_mnt = st->cur_mnt;
    struct gate_component name = {};
#ifdef HEARTH_MANAGED_GATE_TEST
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
#ifdef HEARTH_MANAGED_GATE_TEST
            struct dentry *sp = d->d_parent;
            const unsigned char *spname = (sp && sp != d) ? sp->d_name.name : NULL;
#else
            struct dentry *sp = BPF_CORE_READ(d, d_parent);
            const unsigned char *spname = (sp && sp != d) ? BPF_CORE_READ(sp, d_name.name) : NULL;
#endif
            char pname[8] = {};
            if (spname && bpf_probe_read_kernel_str(pname, sizeof(pname), spname) == 6 &&
                EXACT(pname, "state")) {
                st->result = GATE_STARTUP;
                return 1;
            }
        } else if (*zone == HELD_COMPONENT || *zone == VOLATILE_COMPONENT) {
            if (st->op == WRITE_OPEN && *zone == HELD_COMPONENT && EXACT(name.name, "quarantine")) {
                st->result = GATE_STARTUP;
                return 1;
            }
            if (st->managed && (st->op == EXECUTE ||
                (*zone == HELD_COMPONENT && (st->op == LINK || st->op == READER_ALIAS)))) {
                st->result = DOWNLOADS;
                return 1;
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
                (st->op == WRITE_OPEN || (*zone != DOCUMENTS && *zone != GATE_STARTUP))) {
                st->result = *zone;
                return 1;
            }
        }
    }
    if (d == st->root_dentry && cur_mnt == st->root_mnt) {
        st->result = OTHER;
        return 1;
    }
#ifdef HEARTH_MANAGED_GATE_TEST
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
#ifdef HEARTH_MANAGED_GATE_TEST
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

static __noinline int ancestry_cross_mount(struct dentry *d, struct vfsmount *cur_mnt,
                                           int op, int managed) {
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
        .managed = managed,
        .result = UNRESOLVED,
    };
#ifdef HEARTH_MANAGED_GATE_TEST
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
                                              int op) {
    __u32 key = 0;
    struct buffer *buf = bpf_map_lookup_elem(&scratch, &key);
    if (!rule || !path || !target_d || !buf) return UNRESOLVED;
    if (!inode) {
#ifdef __bpf__
        inode = BPF_CORE_READ(path->dentry, d_inode);
#else
        if (path->dentry && path->mnt)
            inode = path->dentry->d_inode;
#endif
    }
    if (!in_child_userns(bpf_get_current_task_btf()) && !is_subtree_bind(path, inode, rule->uid))
        return OTHER;
    int alias = resolve_home_alias(rule, target_d, buf, op);
    if (alias == ALIAS_UNRESOLVED) return UNRESOLVED;
    if (alias == ALIAS_DOWNLOADS) return DOWNLOADS;
    if (alias > 0) {
        int exec = (op == EXECUTE);
        int writing = (op == WRITE_OPEN || op == LINK);
        int reading = (op == READ_OPEN || op == READER_ALIAS);
        return gate_classify_scratch(rule->uid, exec, writing, reading);
    }
    return OTHER;
}

static __always_inline int unresolved_path(const struct policy *rule, const struct path *path,
                                          struct dentry *leaf, int op, int managed,
                                          struct inode *inode) {
    struct task_struct *task = bpf_get_current_task_btf();
    if (!task->fs) return deny(UNRESOLVED);
    struct dentry *target_d = leaf ? leaf : path->dentry;
    int scope = alias_unresolved_scope(rule, path, target_d, inode, op);
    if (scope != OTHER) return deny(scope);
    if (task->fs->root.mnt == path->mnt) {
        scope = ancestry(target_d, op, managed);
    } else {
        scope = ancestry_cross_mount(target_d, path->mnt, op, managed);
    }
    return scope == OTHER ? 0 : deny(scope);
}

// Internal permission only. Desktop grants cannot request this bit.
#define RESTORE_PAYLOAD (1U << 31)
static __noinline __u32 image_rights(const struct policy *rule, struct task_struct *task) {
    struct mm_struct *mm = task->mm;
    if (!mm) return 0;
    struct file *image = mm->exe_file;
    if (!image) return 0;
    struct inode *inode = image->f_inode;
    __u32 dev = inode_dev_id(inode);
    __u32 rights = rights_for(rule, dev, inode->i_ino);
    if (rule->restorer.ino && rule->restorer.ino == inode->i_ino &&
        rule->restorer.dev == dev)
        rights |= RESTORE_PAYLOAD;
    return rights;
}

HEARTH_BPF_GLOBAL __u32 gate_current_rights(__u32 uid) {
    const struct policy *rule = bpf_map_lookup_elem(&rules, &uid);
    if (!rule) return 0;
    return image_rights(rule, bpf_get_current_task_btf());
}

HEARTH_BPF_GLOBAL int gate_enforce_scope(__u32 uid, int scope) {
    const struct policy *rule = bpf_map_lookup_elem(&rules, &uid);
    if (!rule) return 0;
    struct task_struct *task = bpf_get_current_task_btf();
    __u32 rights = task->ptrace ? 0 : image_rights(rule, task);
    int blocked = missing_scope(scope, rights);
    return blocked == OTHER ? 0 : (deny(blocked) != 0);
}

HEARTH_BPF_GLOBAL int gate_in_child_userns(void) {
    return in_child_userns(bpf_get_current_task_btf());
}

static __always_inline int deny_if_nonzero(int blocked) {
    if (!blocked) return 0;
    // Keep the errno constant on the denial branch. Clang 18 otherwise emits
    // a negated subprog scalar (r0 = -r0) whose range Linux 6.12 loses at LSM exit.
    int denied = -EPERM;
#ifdef barrier_var
    barrier_var(denied);
#endif
    return denied;
}

static __always_inline int enforce_scope(const struct policy *rule, int scope) {
    return deny_if_nonzero(gate_enforce_scope(rule->uid, scope));
}

// All hooks honor a prior denial. No userspace round trip or pathname watch.
enum action { READ_PATH, EXEC_PATH, PROTECT };
static __always_inline int restrict_path(struct file *file, int exec, __u32 probe,
                                          unsigned long prot) {
    __u32 key = 0;
    if (probe) observe(probe);
    __u32 uid = bpf_get_current_uid_gid();
    const struct policy *rule = bpf_map_lookup_elem(&rules, &uid);
    if (!rule) return 0;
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
        __u32 rights = gate_current_rights(uid);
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
    int managed = managed_readers(rule);
    if (anonymous || !file) {
        // Enforce W^X on anonymous mappings in managed mode even for ungranted
        // processes, while leaving anonymous RX (without PROT_WRITE) available
        // to non-granted JIT runtimes.
        if (managed && (prot & PROT_WRITE)) return deny(MAPPING);
        return 0;
    }
    struct inode *target = file->f_inode;
    // Cover a direct launch and the dynamic loader mapping the same image.
    // Do not accept an unlinked backing file even when its owner is root.
    if (exec && managed && (!target->i_nlink ||
        unsafe_managed_image(target->i_uid.val, target->i_mode, prot & PROT_WRITE)))
        return deny(MAPPING);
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
        // file_mprotect cannot use legacy bpf_d_path. Some kernels (6.17)
        // export the kfunc but reject an untrusted vm_file argument. Keep
        // the existing fail-closed ancestor check in that case.
        n = bpf_core_field_exists(struct vm_area_struct__safe_trusted_or_null, vm_file) &&
            bpf_ksym_exists(bpf_path_d_path) ?
            bpf_path_d_path(&file->f_path, buf->bytes, PATH_BYTES) : -ENAMETOOLONG;
    } else {
        n = bpf_d_path(&file->f_path, buf->bytes, PATH_BYTES);
    }
    int reading = !exec && (file->f_mode & FMODE_READ);
    int scope = UNRESOLVED;
    if (n == -ENAMETOOLONG && (rule->core || exec == PROTECT)) {
        int op = exec ? EXECUTE : writing ? WRITE_OPEN : READ_OPEN;
        int result = unresolved_path(rule, &file->f_path, NULL, op, managed, target);
        if (result || !reading || !rule->readers[0].ino) return result;
    } else if (n < 1) {
        if (exec || rule->core) return deny(UNRESOLVED);
    } else {
        int alias_checked = 0;
    reclassify_path:
        scope = gate_classify_scratch(uid, exec, writing, reading);
        if (scope == OTHER) {
            if (!alias_checked) {
                alias_checked = 1;
                // User subtree bind mounts and child user/mount namespaces can
                // expose protected home subtrees at unrelated visible paths.
                // Anchor on the user's pinned home inode so system/Btrfs subvol
                // paths (/usr/lib64/firefox, /usr/bin/gh, ~/src/systemd/unit.c)
                // never false-positive.
                if (gate_in_child_userns() || is_subtree_bind(&file->f_path, target, uid)) {
                    int op = exec ? EXECUTE : writing ? WRITE_OPEN : READ_OPEN;
                    int alias = resolve_home_alias(rule, file->f_path.dentry, buf, op);
                    if (alias == ALIAS_UNRESOLVED) return deny(UNRESOLVED);
                    if (alias == ALIAS_DOWNLOADS) {
                        scope = DOWNLOADS;
                    } else if (alias > 0) {
                        goto reclassify_path;
                    }
                }
            }
            if (scope == OTHER) {
                // Hard links or cross-mount aliases for enrolled interpreters.
                if (managed && reading && target->i_uid.val) {
                    if (!check_interpreter(rule, buf)) return 0;
                    if (target->i_nlink > 1 ||
                        ancestry_ex(file->f_path.dentry->d_parent, READER_ALIAS, 1, 1) != OTHER)
                        return deny(DOWNLOADS);
                }
                return 0;
            }
        }
        if (exec) return deny(scope);
        if (rule->core && scope != DOWNLOADS) {
            if (writing && !reading && gate_scratch_is_quarantine(uid)) {
                struct task_struct *task = bpf_get_current_task_btf();
                if (!task->ptrace && (gate_current_rights(uid) & RESTORE_PAYLOAD))
                    return 0;
            }
            return deny_if_nonzero(gate_enforce_scope(uid, scope));
        }
    }
    // Keep registered interpreter reads separate from ordinary scans. Check
    // interpreter identity only for held paths or an incomplete path walk.
    return check_interpreter(rule, buf) ? deny(scope) : 0;
}

SEC("lsm/file_open")
int BPF_PROG(hearth_open, struct file *file, int ret) {
    (void)ctx;
    if (ret) return ret;
    if (((file->f_mode & FMODE_WRITE) || (file->f_flags & O_TRUNC)) && isolated())
        return refuse(WRITE,ISOLATION);
    return restrict_path(file, READ_PATH, OBSERVED_OPEN, 0);
}

SEC("lsm/bprm_check_security")
int BPF_PROG(hearth_exec, struct linux_binprm *bprm, int ret) {
    (void)ctx;
    if (ret) return ret;
    if (isolated()) return refuse(EXEC,ISOLATION);
    return restrict_path(bprm->file, EXEC_PATH, 0, 0);
}

SEC("lsm/mmap_file")
int BPF_PROG(hearth_mmap, struct file *file, unsigned long reqprot,
             unsigned long prot, unsigned long flags, int ret) {
    (void)ctx; (void)reqprot; (void)flags;
    if (ret || !(prot & PROT_EXEC)) return ret;
    return restrict_path(file, EXEC_PATH, OBSERVED_MMAP, prot);
}

SEC("lsm/file_mprotect")
int BPF_PROG(hearth_mprotect, struct vm_area_struct *vma, unsigned long reqprot,
             unsigned long prot, int ret) {
    (void)ctx; (void)reqprot;
    if (ret || !(prot & PROT_EXEC)) return ret;
    return restrict_path(vma->vm_file, PROTECT, 0, prot);
}

#ifdef __bpf__
struct task_struct___hearth_comm { char comm[16]; } __attribute__((preserve_access_index));

static __always_inline int is_sensitive_cred_comm(const char *comm) {
    return EXACT(comm, "ssh-agent") || EXACT(comm, "gpg-agent") ||
           EXACT(comm, "gnome-keyring-d") || EXACT(comm, "kwalletd5") ||
           EXACT(comm, "kwalletd6") || EXACT(comm, "ksecretd") ||
           EXACT(comm, "keepassxc");
}

static __always_inline int task_is_sensitive_cred(struct task_struct *t) {
    if (!t) return 0;
    char comm[16] = {};
    const struct task_struct___hearth_comm *tcomm = (const struct task_struct___hearth_comm *)t;
    return BPF_CORE_READ_STR_INTO(&comm, tcomm, comm) > 1 && is_sensitive_cred_comm(comm);
}
#endif

SEC("lsm/ptrace_access_check")
int BPF_PROG(hearth_ptrace, struct task_struct *target, unsigned int mode, int ret) {
    (void)ctx;
    // Ordinary procfs metadata queries carry READ instead of ATTACH.
    if (ret || !(mode & PTRACE_MODE_ATTACH) || !target) return ret;
#ifdef __bpf__
    __u32 key = BPF_CORE_READ(target, real_cred, uid.val);
#else
    __u32 key = target->real_cred->uid.val;
#endif
    const struct policy *rule = bpf_map_lookup_elem(&rules, &key);
    if (!rule || !rule->core || rule->uid != key) return 0;
    if ((rule->grants[0].ino || rule->restorer.ino) && image_rights(rule, target))
        return deny(GATE_PTRACE);
#ifdef __bpf__
    __u32 caller_uid = (__u32)bpf_get_current_uid_gid();
    __u32 caller_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    __u32 target_tgid = BPF_CORE_READ(target, tgid);
    if (caller_uid == key && caller_tgid != target_tgid) {
        struct task_struct *leader = BPF_CORE_READ(target, group_leader);
        if (task_is_sensitive_cred(target) || (leader && leader != target && task_is_sensitive_cred(leader))) {
            struct task_struct *caller = bpf_get_current_task_btf();
            if (!caller || caller->ptrace || !(image_rights(rule, caller) & RESTORE_PAYLOAD))
                return deny(GATE_PTRACE);
        }
    }
#endif
    return 0;
}

// path_* hooks supply a trusted parent path plus a locked dentry. The
// verifier only accepts a kernel path for bpf_d_path. Append the leaf into
// the extra space in the per-CPU buffer without manufacturing a path.
enum mutation_op { MUT_WRITE, MUT_LINK, MUT_RENAME_SRC, MUT_NOREPLACE_SRC };
static __noinline int gate_mutation(const struct path *path, struct dentry *leaf, int op) {
    if (isolated()) return refuse(WRITE,ISOLATION);
    __u32 uid = bpf_get_current_uid_gid();
    const struct policy *rule = bpf_map_lookup_elem(&rules, &uid);
    if (!rule || !rule->core) return 0;
    int managed = managed_readers(rule);
    __u32 key = 0;
    struct buffer *buf = bpf_map_lookup_elem(&scratch, &key);
    if (!buf) return deny(UNRESOLVED);
    long n = bpf_d_path((struct path *)path, buf->bytes, PATH_BYTES);
    if (n == -ENAMETOOLONG) {
        if (op == MUT_LINK) return deny(UNRESOLVED);
        if (op >= MUT_RENAME_SRC && managed &&
            ancestry(path->dentry, READER_ALIAS, 1) != OTHER)
            return deny(DOWNLOADS);
        return unresolved_path(rule, path, leaf, WRITE_OPEN, managed, NULL);
    }
    if (n < 1 || n > PATH_BYTES) return deny(UNRESOLVED);
    if (leaf) {
        buf->bytes[n - 1] = '/';
        if (bpf_probe_read_kernel_str(buf->bytes + n, NAME_BYTES, leaf->d_name.name) < 1)
            return deny(UNRESOLVED);
    }
    int alias_checked = 0;
reclassify_mut:;
    int scope = gate_classify_scratch(uid, 0, 1, 0);
    if (op == MUT_LINK && (scope != OTHER || gate_classify_scratch(uid, 1, 0, 0) != OTHER))
        return deny(HARDLINK);
    if (op >= MUT_RENAME_SRC && managed && gate_scratch_is_quarantine(uid)) {
        // vault.restore authorizes and rechecks the held file before
        // renameat2(RENAME_NOREPLACE). Destination policy still applies.
        struct task_struct *task = bpf_get_current_task_btf();
        if (!alias_checked && op == MUT_NOREPLACE_SRC && leaf && EXACT(buf->bytes + n, "payload") &&
            !task->ptrace && (gate_current_rights(uid) & RESTORE_PAYLOAD))
            return 0;
        return deny(DOWNLOADS);
    }
    if (!alias_checked && op == MUT_WRITE && gate_scratch_is_quarantine(uid)) {
        struct task_struct *task = bpf_get_current_task_btf();
        if (!task->ptrace && (gate_current_rights(uid) & RESTORE_PAYLOAD))
            return 0;
    }
    if (scope != OTHER) return deny_if_nonzero(gate_enforce_scope(uid, scope));
    if (!alias_checked) {
        alias_checked = 1;
        struct inode *dir_inode = NULL;
#ifdef __bpf__
        dir_inode = BPF_CORE_READ(path->dentry, d_inode);
#else
        if (path && path->dentry && path->mnt)
            dir_inode = path->dentry->d_inode;
#endif
        if (gate_in_child_userns() || is_subtree_bind(path, dir_inode, uid)) {
            struct dentry *target_d = leaf ? leaf : path->dentry;
            int mut_op = (op == MUT_LINK) ? LINK : WRITE_OPEN;
            int alias = resolve_home_alias(rule, target_d, buf, mut_op);
            if (alias == ALIAS_UNRESOLVED) return deny(UNRESOLVED);
            if (alias == ALIAS_DOWNLOADS) {
                if (op == MUT_LINK) return deny(HARDLINK);
                if (op >= MUT_RENAME_SRC && managed && check_interpreter(rule, buf))
                    return deny(DOWNLOADS);
            } else if (alias > 0) {
                goto reclassify_mut;
            }
        }
    }
    if (op >= MUT_RENAME_SRC && managed) {
        // Block enrolled interpreters from smuggling scripts/data out of
        // held directories (Downloads, Desktop, removable media) via rename,
        // including renaming the Downloads/Desktop root directories themselves.
        int held = gate_classify_scratch(uid, 0, 0, 1) == DOWNLOADS;
        if (!held && home_prefix_match(rule, buf->bytes, rule->home_len)) {
            const char *rel = buf->bytes + rule->home_len;
            held = EXACT(rel, "Downloads") || EXACT(rel, "Desktop");
        }
        if (held && check_interpreter(rule, buf)) return deny(DOWNLOADS);
    }
    return 0;
}

SEC("lsm/path_truncate")
int BPF_PROG(hearth_truncate, const struct path *path, int ret) {
    (void)ctx;
    if (ret) return ret;
    return gate_mutation(path, NULL, MUT_WRITE);
}

static __noinline int file_truncate_blocked(struct file *file) {
    if (isolated()) return refuse(WRITE, ISOLATION) != 0;
    __u32 uid = bpf_get_current_uid_gid();
    const struct policy *rule = bpf_map_lookup_elem(&rules, &uid);
    if (!rule || !rule->core) return 0;
    // Legacy bpf_d_path() is not allowlisted for lsm/file_truncate in Linux.
    // Walk the trusted dentry/mount ancestry directly and enforce scope grants.
    struct task_struct *task = bpf_get_current_task_btf();
    if (!task->fs) return deny(UNRESOLVED) != 0;
    int managed = managed_readers(rule);
    int alias_scope = alias_unresolved_scope(rule, &file->f_path, file->f_path.dentry,
                                             file->f_inode, WRITE_OPEN);
    if (alias_scope == UNRESOLVED) return deny(UNRESOLVED) != 0;
    if (alias_scope == DOWNLOADS) return deny(DOWNLOADS) != 0;
    if (alias_scope != OTHER) return enforce_scope(rule, alias_scope) != 0;
    int scope = (task->fs->root.mnt == file->f_path.mnt)
        ? ancestry(file->f_path.dentry, WRITE_OPEN, managed)
        : ancestry_cross_mount(file->f_path.dentry, file->f_path.mnt, WRITE_OPEN, managed);
    if (scope == UNRESOLVED) return deny(UNRESOLVED) != 0;
    if (scope != OTHER) return enforce_scope(rule, scope) != 0;
    return 0;
}

SEC("lsm/file_truncate")
int BPF_PROG(hearth_file_truncate, struct file *file, int ret) {
    (void)ctx;
    if (ret) return ret;
    return deny_if_nonzero(file_truncate_blocked(file));
}

SEC("lsm/path_unlink")
int BPF_PROG(hearth_unlink, const struct path *dir, struct dentry *dentry, int ret) {
    (void)ctx;
    if (ret) return ret;
    return gate_mutation(dir, dentry, MUT_WRITE);
}

SEC("lsm/path_rmdir")
int BPF_PROG(hearth_rmdir, const struct path *dir, struct dentry *dentry, int ret) {
    (void)ctx;
    if (ret) return ret;
    return gate_mutation(dir, dentry, MUT_WRITE);
}

SEC("lsm/path_rename")
int BPF_PROG(hearth_rename, const struct path *old_dir, struct dentry *old_dentry,
             const struct path *new_dir, struct dentry *new_dentry, unsigned int flags, int ret) {
    (void)ctx;
    if (ret) return ret;
    int old_op = ((flags & 1) && !(flags & 2)) ? MUT_NOREPLACE_SRC : MUT_RENAME_SRC;
    ret = gate_mutation(old_dir, old_dentry, old_op);
    if (ret) return ret;
    return gate_mutation(new_dir, new_dentry, (flags & 2) ? MUT_RENAME_SRC : MUT_WRITE);
}

SEC("lsm/path_link")
int BPF_PROG(hearth_link, struct dentry *source, const struct path *dir,
             struct dentry *dest, int ret) {
    (void)ctx;
    if (ret) return ret;
    if (isolated()) return refuse(WRITE,ISOLATION);
    __u32 uid = bpf_get_current_uid_gid();
    const struct policy *rule = bpf_map_lookup_elem(&rules, &uid);
    if (!rule || !rule->core) return 0;
    int scope = ancestry(source, LINK, managed_readers(rule));
    if (scope != OTHER) return deny(scope == UNRESOLVED ? UNRESOLVED : HARDLINK);
    return gate_mutation(dir, dest, MUT_LINK);
}

SEC("lsm/sb_mount")
int BPF_PROG(hearth_sb_mount, const char *dev_name, const struct path *path,
             const char *type, unsigned long flags, void *data, int ret) {
    (void)ctx; (void)path; (void)data;
    if (ret) return ret;
    if (isolated()) return refuse(WRITE, ISOLATION);
    __u32 uid = bpf_get_current_uid_gid();
    const struct policy *rule = bpf_map_lookup_elem(&rules, &uid);
    if (!rule || !rule->core) return 0;
    if (!gate_in_child_userns()) return 0;
    // Match Linux do_mount() flag precedence (fs/namespace.c).
    if (flags & MS_REMOUNT) return 0;
    if (flags & MS_BIND) goto check_source;
    if (flags & MS_PROPAGATION) return 0;
    if (flags & MS_MOVE) goto check_source;
    // New mount in child userns: allow benign virtual/sandbox fs types used by
    // Flatpak/bwrap, Steam pressure-vessel, Podman, and browser sandboxes;
    // deny overlayfs (which detaches lowerdir d_parent ancestry) and unknown fs.
    char fstype[16] = {};
    if (!type || bpf_probe_read_kernel_str(fstype, sizeof(fstype), type) < 2)
        return deny(UNRESOLVED);
    return safe_userns_fstype(fstype) ? 0 : deny(UNRESOLVED);
check_source:;
    __u32 key = 0;
    struct buffer *buf = bpf_map_lookup_elem(&scratch, &key);
    if (!buf || !dev_name) return deny(UNRESOLVED);
    long r = bpf_probe_read_kernel_str(buf->bytes, PATH_BYTES - 4, dev_name);
    if (r < 2 || r > PATH_BYTES - 4) return deny(UNRESOLVED);
    __u32 len = (__u32)(r - 1);
    if (gate_noncanonical_mount_path(len)) return deny(UNRESOLVED);
    return gate_mount_source_protected(uid, len) ? deny(UNRESOLVED) : 0;
}

SEC("?lsm/move_mount")
int BPF_PROG(hearth_move_mount, const struct path *from_path,
             const struct path *to_path, int ret) {
    (void)ctx; (void)to_path;
    if (ret) return ret;
    if (isolated()) return refuse(WRITE, ISOLATION);
    __u32 uid = bpf_get_current_uid_gid();
    const struct policy *rule = bpf_map_lookup_elem(&rules, &uid);
    if (!rule || !rule->core) return 0;
    if (!gate_in_child_userns()) return 0;
    if (!from_path) return deny(UNRESOLVED);
#ifdef __bpf__
    struct dentry *from_d = BPF_CORE_READ(from_path, dentry);
    struct inode *from_inode = from_d ? BPF_CORE_READ(from_d, d_inode) : NULL;
    unsigned long magic = from_inode ? BPF_CORE_READ(from_inode, i_sb, s_magic) : 0;
#else
    struct dentry *from_d = from_path->dentry;
    struct inode *from_inode = from_d ? from_d->d_inode : NULL;
    unsigned long magic = (from_inode && from_inode->i_sb) ? from_inode->i_sb->s_magic : 0;
#endif
    if (!from_d) return deny(UNRESOLVED);
    // Reject fsopen("overlay"|"fuse") + fsmount() + move_mount() in child userns (QS-1D).
    if (magic == OVERLAYFS_SUPER_MAGIC || magic == FUSE_SUPER_MAGIC) return deny(UNRESOLVED);
    __u32 key = 0;
    struct buffer *buf = bpf_map_lookup_elem(&scratch, &key);
    if (!buf) return deny(UNRESOLVED);
    int alias = resolve_home_alias(rule, from_d, buf, LINK);
    if (alias == ALIAS_UNRESOLVED || alias == ALIAS_DOWNLOADS)
        return deny(alias == ALIAS_DOWNLOADS ? DOWNLOADS : UNRESOLVED);
    if (alias > 0 && gate_mount_source_protected(uid, (__u32)alias))
        return deny(UNRESOLVED);
    return 0;
}

SEC("?lsm/path_symlink")
int BPF_PROG(hearth_symlink, const struct path *dir, struct dentry *dentry,
             const char *old_name, int ret) {
    (void)ctx; (void)dentry; (void)old_name;
    if (ret) return ret;
    if (isolated()) return refuse(WRITE, ISOLATION);
    __u32 uid = bpf_get_current_uid_gid();
    const struct policy *rule = bpf_map_lookup_elem(&rules, &uid);
    if (!rule || !rule->core) return 0;
    struct task_struct *task = bpf_get_current_task_btf();
    if (!task->fs) return deny(UNRESOLVED);
    int scope = (task->fs->root.mnt == dir->mnt)
        ? ancestry(dir->dentry, WRITE_OPEN, managed_readers(rule))
        : ancestry_cross_mount(dir->dentry, dir->mnt, WRITE_OPEN, managed_readers(rule));
    if (scope == UNRESOLVED) return deny(UNRESOLVED);
    if (scope != OTHER) return deny_if_nonzero(enforce_scope(rule, scope));
    return 0;
}
