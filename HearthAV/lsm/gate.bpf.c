// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <linux/errno.h>
#ifndef HEARTH_GATE_TEST
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#endif
#include "policy.h"

// CO-RE relocates each field against the running kernel's BTF.
#ifndef HEARTH_GATE_TEST
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to=record)
#endif
struct qstr { const unsigned char *name; };
struct dentry { struct qstr d_name; };
struct path { void *mnt; void *dentry; };
struct super_block { unsigned int s_dev; };
struct inode { unsigned long i_ino; struct super_block *i_sb; unsigned short i_mode; };
struct file { struct path f_path; struct inode *f_inode; unsigned int f_mode, f_flags; };
struct mm_struct { struct file *exe_file; };
struct task_struct { struct mm_struct *mm; };
struct linux_binprm { struct file *file; };
#ifndef HEARTH_GATE_TEST
#pragma clang attribute pop
#endif

#define FMODE_READ 1
#define FMODE_WRITE 2
#define O_TRUNC 01000
#define PROT_EXEC 4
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
    __u32 dev = inode->i_sb->s_dev;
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

static __always_inline int allowed_image(const struct policy *rule, int scope) {
    struct task_struct *task = bpf_get_current_task_btf();
    struct mm_struct *mm = task->mm;
    if (!mm) return 0;
    struct file *image = mm->exe_file;
    if (!image) return 0;
    struct inode *inode = image->f_inode;
    return granted(rule, scope, inode->i_sb->s_dev, inode->i_ino);
}

// All hooks honor a prior denial. No userspace round trip or pathname watch.
static __always_inline int restrict_path(struct file *file, int exec, __u32 probe) {
    __u32 key = 0;
    const struct policy *rule = bpf_map_lookup_elem(&rules, &key);
    if (!rule) return 0;
    if (probe && rule->loader == bpf_get_current_pid_tgid() >> 32) {
        __u32 *seen = bpf_map_lookup_elem(&observed, &key);
        if (seen) *seen |= probe;
    }
    if (rule->uid != (__u32)bpf_get_current_uid_gid()) return 0;
    int writing = 0;
    if (!exec) {
        if ((file->f_inode->i_mode & IFMT) != IFREG) return 0;
        writing = (file->f_mode & FMODE_WRITE) || (file->f_flags & O_TRUNC);
        if (!(file->f_mode & FMODE_READ) && !(rule->core && writing)) return 0;
    }
    struct buffer *buf = bpf_map_lookup_elem(&scratch, &key);
    if (!buf) return -EACCES;
    long n = bpf_d_path(&file->f_path, buf->bytes, PATH_BYTES);
    if (n < 1) return (exec || rule->core || interpreter(rule, buf)) ? -EACCES : 0;
    int scope = classify(rule, buf->bytes, exec, writing);
    if (scope == OTHER) return 0;
    if (exec) return -EACCES;
    if (!rule->core) return interpreter(rule, buf) ? -EACCES : 0;
    return allowed_image(rule, scope) ? 0 : -EACCES;
}

SEC("lsm/file_open")
int BPF_PROG(hearth_open, struct file *file, int ret) {
    (void)ctx;
    if (ret) return ret;
    return restrict_path(file, 0, OBSERVED_OPEN);
}

SEC("lsm/bprm_check_security")
int BPF_PROG(hearth_exec, struct linux_binprm *bprm, int ret) {
    (void)ctx;
    if (ret) return ret;
    return restrict_path(bprm->file, 1, 0);
}

SEC("lsm/mmap_file")
int BPF_PROG(hearth_mmap, struct file *file, unsigned long reqprot,
             unsigned long prot, unsigned long flags, int ret) {
    (void)ctx; (void)reqprot; (void)flags;
    if (ret || !file || !(prot & PROT_EXEC)) return ret;
    return restrict_path(file, 1, OBSERVED_MMAP);
}

// path_* hooks supply a trusted parent path plus a locked dentry. The
// verifier only accepts a kernel path for bpf_d_path. Append the leaf into
// the extra space in the per-CPU buffer without manufacturing a path.
static __always_inline int mutation(const struct path *path, struct dentry *leaf) {
    __u32 key = 0;
    const struct policy *rule = bpf_map_lookup_elem(&rules, &key);
    if (!rule || !rule->core || rule->uid != (__u32)bpf_get_current_uid_gid()) return 0;
    struct buffer *buf = bpf_map_lookup_elem(&scratch, &key);
    if (!buf) return -EACCES;
    long n = bpf_d_path((struct path *)path, buf->bytes, PATH_BYTES);
    if (n < 1 || n > PATH_BYTES) return -EACCES;
    if (leaf) {
        buf->bytes[n - 1] = '/';
        if (bpf_probe_read_kernel_str(buf->bytes + n, NAME_BYTES, leaf->d_name.name) < 1)
            return -EACCES;
    }
    int scope = classify(rule, buf->bytes, 0, 1);
    if (scope == OTHER) return 0;
    return allowed_image(rule, scope) ? 0 : -EACCES;
}

SEC("lsm/path_truncate")
int BPF_PROG(hearth_truncate, const struct path *path, int ret) {
    (void)ctx;
    if (ret) return ret;
    return mutation(path, NULL);
}

SEC("lsm/path_unlink")
int BPF_PROG(hearth_unlink, const struct path *dir, struct dentry *dentry, int ret) {
    (void)ctx;
    if (ret) return ret;
    return mutation(dir, dentry);
}

SEC("lsm/path_rmdir")
int BPF_PROG(hearth_rmdir, const struct path *dir, struct dentry *dentry, int ret) {
    (void)ctx;
    if (ret) return ret;
    return mutation(dir, dentry);
}

SEC("lsm/path_rename")
int BPF_PROG(hearth_rename, const struct path *old_dir, struct dentry *old_dentry,
             const struct path *new_dir, struct dentry *new_dentry, unsigned int flags, int ret) {
    (void)ctx; (void)flags;
    if (ret) return ret;
    ret = mutation(old_dir, old_dentry);
    if (ret) return ret;
    return mutation(new_dir, new_dentry);
}

char LICENSE[] SEC("license") = "GPL";
