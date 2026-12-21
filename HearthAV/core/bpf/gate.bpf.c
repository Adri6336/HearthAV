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
CONFIG(rules,__u32,struct policy,64);
_Static_assert(sizeof(struct policy)==1056 && __builtin_offsetof(struct policy,grants)==784 &&
               __builtin_offsetof(struct policy,restorer)==1040, "file policy ABI");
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

static __always_inline int check_interpreter(const struct policy *rule, struct buffer *buf) {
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
    __uint(max_entries, 32);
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
static __noinline int ancestry_ex(struct dentry *d, int op, int managed, int allow_sb_root) {
    for (int i = 0; i < 128; i++) {
        struct gate_component name = {};
        if (!d || bpf_probe_read_kernel_str(&name, sizeof(name), d->d_name.name) < 1)
            return UNRESOLVED;
        const __u32 *zone = bpf_map_lookup_elem(&names, &name);
        if (zone) {
            if (*zone == HELD_COMPONENT || *zone == VOLATILE_COMPONENT) {
                if (op == WRITE_OPEN && *zone == HELD_COMPONENT && EXACT(name.name, "quarantine"))
                    return GATE_STARTUP;
                if (managed && (op == EXECUTE ||
                    (*zone == HELD_COMPONENT && (op == LINK || op == READER_ALIAS))))
                    return DOWNLOADS;
            } else {
                if (op == LINK) return *zone;
                if ((op == EXECUTE || op == READER_ALIAS) &&
                    *zone == DOWNLOADS) return DOWNLOADS;
                if ((op == READ_OPEN || op == WRITE_OPEN) && *zone != DOWNLOADS &&
                    (op == WRITE_OPEN || (*zone != DOCUMENTS && *zone != GATE_STARTUP))) return *zone;
            }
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

static __always_inline int is_subtree_bind(const struct path *path, struct inode *inode) {
    if (!path || !path->mnt || !inode) return 0;
#ifdef __bpf__
    struct dentry *mnt_root = BPF_CORE_READ(path->mnt, mnt_root);
    struct dentry *s_root = BPF_CORE_READ(inode, i_sb, s_root);
    return mnt_root && s_root && mnt_root != s_root;
#else
    struct super_block *sb = inode->i_sb;
    return path->mnt->mnt_root && sb && sb->s_root && path->mnt->mnt_root != sb->s_root;
#endif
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
        if (*zone == HELD_COMPONENT || *zone == VOLATILE_COMPONENT) {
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

static __always_inline int unresolved_path(const struct path *path, int op, int managed) {
    struct task_struct *task = bpf_get_current_task_btf();
    if (!task->fs) return deny(UNRESOLVED);
    int scope;
    if (task->fs->root.mnt == path->mnt) {
        scope = ancestry(path->dentry, op, managed);
    } else {
        scope = ancestry_cross_mount(path->dentry, path->mnt, op, managed);
    }
    return scope == OTHER ? 0 : deny(scope);
}

// Internal permission only. Desktop grants cannot request this bit.
#define RESTORE_PAYLOAD (1U << 31)
static __always_inline __u32 image_rights(const struct policy *rule, struct task_struct *task) {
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

static __always_inline int enforce_scope(const struct policy *rule, int scope) {
    struct task_struct *task = bpf_get_current_task_btf();
    __u32 rights = task->ptrace ? 0 : image_rights(rule, task);
    int blocked = missing_scope(scope, rights);
    return blocked == OTHER ? 0 : deny(blocked);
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
        int result = unresolved_path(&file->f_path, op, managed);
        if (result || !reading || !rule->readers[0].ino) return result;
    } else if (n < 1) {
        if (exec || rule->core) return deny(UNRESOLVED);
    } else {
        scope = classify_access(rule, buf->bytes, exec, writing, reading);
        if (scope == OTHER) {
            // Subtree bind mounts (mnt_root != s_root) and non-init user/mount
            // namespaces can expose protected trees at unrelated visible paths.
            // Walk the true underlying dentry ancestry across ALL scopes
            // regardless of interpreter identity.
            struct task_struct *task = bpf_get_current_task_btf();
            if (in_child_userns(task) || is_subtree_bind(&file->f_path, target)) {
                int op = exec ? EXECUTE : writing ? WRITE_OPEN : READ_OPEN;
                int alias = ancestry_ex(file->f_path.dentry, op, managed, 1);
                if (alias == UNRESOLVED) return deny(UNRESOLVED);
                if (alias != OTHER) {
                    if (exec) return deny(alias);
                    if (rule->core && alias != DOWNLOADS) return enforce_scope(rule, alias);
                    return check_interpreter(rule, buf) ? deny(alias) : 0;
                }
                if (reading && (rule->readers[0].ino || !rule->core) &&
                    ancestry_ex(file->f_path.dentry, READER_ALIAS, managed, 1) != OTHER &&
                    check_interpreter(rule, buf))
                    return deny(DOWNLOADS);
            }
            // Hard links or cross-mount aliases for enrolled interpreters.
            if (managed && reading && target->i_uid.val) {
                if (!check_interpreter(rule, buf)) return 0;
                if (target->i_nlink > 1 ||
                    ancestry_ex(file->f_path.dentry->d_parent, READER_ALIAS, 1, 1) != OTHER)
                    return deny(DOWNLOADS);
            }
            return 0;
        }
        if (exec) return deny(scope);
        if (rule->core && scope != DOWNLOADS) {
            if (writing && !reading && is_quarantine_path(rule, buf->bytes)) {
                struct task_struct *task = bpf_get_current_task_btf();
                if (!task->ptrace && (image_rights(rule, task) & RESTORE_PAYLOAD))
                    return 0;
            }
            return enforce_scope(rule, scope);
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

SEC("lsm/ptrace_access_check")
int BPF_PROG(hearth_ptrace, struct task_struct *target, unsigned int mode, int ret) {
    (void)ctx;
    // Ordinary procfs metadata queries carry READ instead of ATTACH.
    if (ret || !(mode & PTRACE_MODE_ATTACH)) return ret;
    __u32 key = target->real_cred->uid.val;
    const struct policy *rule = bpf_map_lookup_elem(&rules, &key);
    if (rule && rule->core && rule->grants[0].ino && rule->uid == target->real_cred->uid.val &&
        image_rights(rule, target)) return deny(GATE_PTRACE);
    return 0;
}

// path_* hooks supply a trusted parent path plus a locked dentry. The
// verifier only accepts a kernel path for bpf_d_path. Append the leaf into
// the extra space in the per-CPU buffer without manufacturing a path.
enum mutation_op { MUT_WRITE, MUT_LINK, MUT_RENAME_SRC, MUT_NOREPLACE_SRC };
static __always_inline int gate_mutation(const struct path *path, struct dentry *leaf, int op) {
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
        return unresolved_path(path, WRITE_OPEN, managed);
    }
    if (n < 1 || n > PATH_BYTES) return deny(UNRESOLVED);
    if (leaf) {
        buf->bytes[n - 1] = '/';
        if (bpf_probe_read_kernel_str(buf->bytes + n, NAME_BYTES, leaf->d_name.name) < 1)
            return deny(UNRESOLVED);
    }
    int scope = gate_classify(rule, buf->bytes, 0, 1);
    if (op == MUT_LINK && (scope != OTHER || gate_classify(rule, buf->bytes, 1, 0) != OTHER))
        return deny(HARDLINK);
    if (op >= MUT_RENAME_SRC && managed && is_quarantine_path(rule, buf->bytes)) {
        // vault.restore authorizes and rechecks the held file before
        // renameat2(RENAME_NOREPLACE). Destination policy still applies.
        struct task_struct *task = bpf_get_current_task_btf();
        if (op == MUT_NOREPLACE_SRC && leaf && EXACT(buf->bytes + n, "payload") &&
            !task->ptrace && (image_rights(rule, task) & RESTORE_PAYLOAD))
            return 0;
        return deny(DOWNLOADS);
    }
    if (op == MUT_WRITE && is_quarantine_path(rule, buf->bytes)) {
        struct task_struct *task = bpf_get_current_task_btf();
        if (!task->ptrace && (image_rights(rule, task) & RESTORE_PAYLOAD))
            return 0;
    }
    if (scope != OTHER) return enforce_scope(rule, scope);
    {
        struct inode *dir_inode = NULL;
#ifdef __bpf__
        dir_inode = BPF_CORE_READ(path->dentry, d_inode);
#else
        if (path && path->dentry && path->mnt)
            dir_inode = path->dentry->d_inode;
#endif
        struct task_struct *task = bpf_get_current_task_btf();
        if (in_child_userns(task) || is_subtree_bind(path, dir_inode)) {
            struct dentry *target_d = leaf ? leaf : path->dentry;
            int mut_op = (op == MUT_LINK) ? LINK : WRITE_OPEN;
            int alias = ancestry_ex(target_d, mut_op, managed, 1);
            if (alias == UNRESOLVED) return deny(UNRESOLVED);
            if (alias != OTHER) {
                if (op == MUT_LINK) return deny(HARDLINK);
                return enforce_scope(rule, alias);
            }
            if (op >= MUT_RENAME_SRC && managed &&
                ancestry_ex(target_d, READER_ALIAS, 1, 1) != OTHER &&
                check_interpreter(rule, buf))
                return deny(DOWNLOADS);
        }
    }
    if (op >= MUT_RENAME_SRC && managed) {
        // Block enrolled interpreters from smuggling scripts/data out of
        // held directories (Downloads, Desktop, removable media) via rename.
        if (classify_access(rule, buf->bytes, 0, 0, 1) == DOWNLOADS &&
            check_interpreter(rule, buf))
            return deny(DOWNLOADS);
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
    return file_truncate_blocked(file) ? -EPERM : 0;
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

static __always_inline int mount_blocked(void) {
    if (isolated()) return refuse(WRITE, ISOLATION);
    __u32 uid = bpf_get_current_uid_gid();
    const struct policy *rule = bpf_map_lookup_elem(&rules, &uid);
    if (!rule || !rule->core) return 0;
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
