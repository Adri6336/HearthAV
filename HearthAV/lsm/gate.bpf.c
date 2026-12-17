// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <linux/errno.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "gate.h"

// CO-RE relocates each field against the running kernel's BTF.
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to=record)
struct path { void *mnt; void *dentry; };
struct super_block { unsigned int s_dev; };
struct inode { unsigned long i_ino; struct super_block *i_sb; unsigned short i_mode; };
struct file { struct path f_path; struct inode *f_inode; unsigned int f_mode; };
struct mm_struct { struct file *exe_file; };
struct task_struct { struct mm_struct *mm; };
struct linux_binprm { struct file *file; };
#pragma clang attribute pop

#define FMODE_READ 1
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
// BPF LSM. Record one bit for the loader's own open before reporting ready.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __uint(map_flags, BPF_F_RDONLY);
    __type(key, __u32);
    __type(value, __u32);
} observed SEC(".maps");

struct buffer { char bytes[4096]; };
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
#pragma unroll
    for (int i = 0; i < INTERPRETERS; i++)
        if (rule->readers[i].ino == ino && rule->readers[i].dev == dev) return 1;
    // Keep covering a distribution upgrade at the same canonical path.
    // This also lets the service retain both links while reporting drift.
    long n = bpf_d_path(&image->f_path, buf->bytes, sizeof(buf->bytes));
    if (n < 1) return 1;
    if (n > PREFIX_SIZE) return 0;
#pragma unroll
    for (int i = 0; i < INTERPRETERS; i++) {
        for (int j = 0; j < PREFIX_SIZE; j++) {
            if (rule->readers[i].name[j] != buf->bytes[j]) break;
            if (!buf->bytes[j]) return 1;
        }
    }
    return 0;
}

// This non-sleepable hook needs no userspace round trip, pathname watch or
// file cache. No opener can race a registration step after mkdir or rename.
static __always_inline int restrict_path(struct file *file, int ret, int exec) {
    if (ret) return ret;
    __u32 key = 0;
    const struct policy *rule = bpf_map_lookup_elem(&rules, &key);
    if (!rule) return 0;
    if (!exec && rule->loader == bpf_get_current_pid_tgid() >> 32) {
        __u32 *seen = bpf_map_lookup_elem(&observed, &key);
        if (seen) *seen = 1;
    }
    if (rule->uid != (__u32)bpf_get_current_uid_gid()) return 0;
    if (!exec && (!(file->f_mode & FMODE_READ) || (file->f_inode->i_mode & IFMT) != IFREG))
        return 0;
    struct buffer *buf = bpf_map_lookup_elem(&scratch, &key);
    if (!buf) return -EACCES;
    long n = bpf_d_path(&file->f_path, buf->bytes, sizeof(buf->bytes));
    if (n < 1) return (exec || interpreter(rule, buf)) ? -EACCES : 0;
    // A literal trailing slash keeps similarly named siblings out of scope.
    for (int i = 0; i < PREFIX_SIZE; i++) {
        if (!rule->prefix[i]) break;
        if (buf->bytes[i] != rule->prefix[i]) return 0;
    }
    return (exec || interpreter(rule, buf)) ? -EACCES : 0;
}
SEC("lsm/file_open")
int BPF_PROG(hearth_open, struct file *file, int ret) {
    (void)ctx;
    return restrict_path(file, ret, 0);
}

SEC("lsm/bprm_check_security")
int BPF_PROG(hearth_exec, struct linux_binprm *bprm, int ret) {
    (void)ctx;
    return restrict_path(bprm->file, ret, 1);
}

char LICENSE[] SEC("license") = "GPL";
