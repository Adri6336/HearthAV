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
struct super_block { unsigned int s_dev; unsigned long s_magic; struct dentry *s_root; };
struct inode {
    unsigned long i_ino;
    struct super_block *i_sb;
    unsigned short i_mode;
    unsigned int i_nlink;
    unsigned int i_generation;
    struct { unsigned int val; } i_uid;
};
struct btrfs_root___hearth { unsigned int anon_dev; };
struct btrfs_inode___hearth { struct btrfs_root___hearth *root; struct inode vfs_inode; };
struct file { struct path f_path; struct inode *f_inode; unsigned int f_mode, f_flags; void *private_data; };
struct linux_binprm { struct file *file; };
struct signal_struct { struct { int counter; } live; };
struct mm_struct { struct file *exe_file; };
struct vm_area_struct { struct file *vm_file; };
struct user_namespace { int level; };
struct mnt_namespace { struct user_namespace *user_ns; };
struct nsproxy { struct mnt_namespace *mnt_ns; };
struct cred { struct { unsigned int val; } uid, euid, fsuid, suid; struct user_namespace *user_ns; };
struct fs_struct { struct path root; };
struct task_struct {
    struct fs_struct *fs;
    unsigned int ptrace, flags;
    const struct cred *real_cred;
    const struct cred *cred;
    struct nsproxy *nsproxy;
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

#ifndef BTRFS_SUPER_MAGIC
#define BTRFS_SUPER_MAGIC 0x9123683e
#endif
#ifndef BTRFS_FIRST_FREE_OBJECTID
#define BTRFS_FIRST_FREE_OBJECTID 256ULL
#endif
#ifndef OVERLAYFS_SUPER_MAGIC
#define OVERLAYFS_SUPER_MAGIC 0x794c7630
#endif

#ifndef HEARTH_BTRFS_LAYOUT_DEFINED
#define HEARTH_BTRFS_LAYOUT_DEFINED
struct btrfs_layout {
    __u32 vfs_inode_off;
    __u32 root_off;
    __u32 anon_dev_off;
    __u32 valid;
};
_Static_assert(sizeof(struct btrfs_layout) == 16, "btrfs layout ABI");
#endif

enum bpf_func_id___hearth {
    BPF_FUNC_loop___hearth = 181,
    BPF_FUNC_xdp_load_bytes___hearth = 189,
};

// Resolve the userspace-visible device ID for a Btrfs inode. On Btrfs, stat(2)
// reports BTRFS_I(inode)->root->anon_dev rather than inode->i_sb->s_dev.
// Prefers userspace-populated BTF offsets (works on modular Btrfs kernels without
// CO-RE module BTF), falling back to built-in CO-RE or i_sb->s_dev.
static __always_inline __u32 inode_dev_id_btrfs(struct inode *inode,
                                                const struct btrfs_layout *cfg,
                                                __u32 fallback_dev) {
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
        return fallback_dev;
    }
#ifdef __bpf__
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
    return fallback_dev;
}
