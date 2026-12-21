// SPDX-License-Identifier: GPL-2.0-only
#pragma once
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
    unsigned int i_nlink;
    unsigned int i_generation;
    struct { unsigned int val; } i_uid;
};
struct file { struct path f_path; struct inode *f_inode; unsigned int f_mode, f_flags; void *private_data; };
struct linux_binprm { struct file *file; };
struct signal_struct { struct { int counter; } live; };
struct mm_struct { struct file *exe_file; };
struct vm_area_struct { struct file *vm_file; };
struct cred { struct { unsigned int val; } uid, euid, fsuid, suid; };
struct fs_struct { struct path root; };
struct task_struct {
    struct fs_struct *fs;
    unsigned int ptrace, flags;
    const struct cred *real_cred;
    struct mm_struct *mm;
    int pid, tgid, exit_state;
    struct css_set *cgroups;
    __u64 start_boottime;
    struct task_struct *real_parent, *group_leader;
    struct signal_struct *signal;
};
#if defined(__TARGET_ARCH_arm64)
struct user_pt_regs { __u64 regs[31]; __u64 sp; __u64 pc; __u64 pstate; };
struct pt_regs { struct user_pt_regs user_regs; };
#else
struct pt_regs { unsigned long di, si, ax, dx, r10, cs, bx, cx, bp; };
#endif
struct kernel_clone_args { __u64 flags; };
struct sock_common {
    unsigned short skc_family;
    unsigned char skc_state;
    __be16 skc_dport;
    __u16 skc_num;
    __be32 skc_daddr;
    struct { __u8 bytes[16]; } skc_v6_daddr;
};
struct kernfs_node { __u64 id; };
struct cgroup { struct kernfs_node *kn; };
struct css_set { struct cgroup *dfl_cgrp; };
struct sock_cgroup_data { struct cgroup *cgroup; };
struct sock { struct sock_common __sk_common; struct sock_cgroup_data sk_cgrp_data; unsigned short sk_protocol; struct { unsigned int val; } sk_uid; };
struct socket { short type; struct sock *sk; };
struct msghdr { void *msg_name; int msg_namelen; };
#pragma clang attribute pop
