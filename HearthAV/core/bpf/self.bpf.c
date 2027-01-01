// SPDX-License-Identifier: GPL-2.0-only
#include "include/daemon_identity.h"
// Load attempts are audited on LSM boots. Object enforcement is opt-in.
// Never treat a caller's FD number as a kernel object ID.
// Only a verified kernel bpf_map ID or an explicit object-ID request is
// comparable with the enrolled inventory. Existing FDs are outside this gate.
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to=record)
struct bpf_map { __u32 id; };
#pragma clang attribute pop
struct protected_key { __u32 kind, id; };
CONFIG(protected_bpf_objs,struct protected_key,__u32,512);
CONFIG(protected_disk,struct anchor,__u32,512);
CONFIG(protected_pids,__u32,__u64,32);

static __always_inline int is_protected_task(struct task_struct *target) {
    if (!target) return 0;
    if (daemon_task(target)) return 1;
    __u32 tgid = target->tgid;
    __u64 *expected_start = bpf_map_lookup_elem(&protected_pids, &tgid);
    if (!expected_start || !*expected_start) return 0;
    return target->group_leader && target->group_leader->start_boottime == *expected_start;
}

static __always_inline int armed(void) {
    __u32 key=0;
    struct self_cfg *cfg = bpf_map_lookup_elem(&self_protect_cfg,&key);
    if (!cfg || !cfg->mode) return 0;
    if (cfg->mode==2 && bpf_ktime_get_boot_ns()<cfg->until) return 0;
    // Preserve PID 1 and root recovery. No exception by comm or executable
    // basename, and the daemon is identified by PID and kernel start time.
    struct task_struct *task=bpf_get_current_task_btf();
    return (__u32)bpf_get_current_uid_gid()!=0 && task->tgid!=1 &&
        !matches_daemon(cfg->daemon,cfg->start,task->tgid,task->group_leader->start_boottime);
}
static __always_inline int self_guard_active(struct task_struct *task) {
    __u32 key = 0;
    struct self_cfg *cfg = bpf_map_lookup_elem(&self_protect_cfg, &key);
    if (!cfg || !task || !task->group_leader) return 0;
    if (!cfg->mode) return cfg->daemon && !cfg->start && (__u32)task->tgid != cfg->daemon;
    if (cfg->mode == 2 && bpf_ktime_get_boot_ns() < cfg->until) return 0;
    return !matches_daemon(cfg->daemon, cfg->start, task->tgid, task->group_leader->start_boottime);
}
// daemon_task() is defined once in sensor.bpf.c for the shared plane.bpf.c unit.
SEC("lsm/bpf_map")
int BPF_PROG(guard_map,struct bpf_map *map,unsigned int mode,int ret) {
    (void)ctx;
    struct task_struct *task = bpf_get_current_task_btf();
    if (ret || !(mode&2) || !self_guard_active(task)) return ret;
    struct protected_key key = {1,map->id};
    return bpf_map_lookup_elem(&protected_bpf_objs,&key) ? refuse(WRITE,SELF_DEFENSE) : 0;
}

static __always_inline int is_audited_bpf_prog(__u32 type) {
    switch (type) {
    case BPF_PROG_TYPE_LSM:
    case BPF_PROG_TYPE_KPROBE:
    case BPF_PROG_TYPE_RAW_TRACEPOINT:
    case BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE:
    case BPF_PROG_TYPE_TRACING:
    case BPF_PROG_TYPE_XDP:
    case BPF_PROG_TYPE_SCHED_CLS:
    case BPF_PROG_TYPE_SCHED_ACT:
    case BPF_PROG_TYPE_SOCKET_FILTER:
    case BPF_PROG_TYPE_CGROUP_SKB:
    case BPF_PROG_TYPE_CGROUP_SOCK:
    case BPF_PROG_TYPE_CGROUP_DEVICE:
    case BPF_PROG_TYPE_CGROUP_SOCK_ADDR:
    case BPF_PROG_TYPE_CGROUP_SYSCTL:
    case BPF_PROG_TYPE_CGROUP_SOCKOPT:
    case BPF_PROG_TYPE_LWT_IN:
    case BPF_PROG_TYPE_LWT_OUT:
    case BPF_PROG_TYPE_LWT_XMIT:
    case BPF_PROG_TYPE_LWT_SEG6LOCAL:
    case BPF_PROG_TYPE_SOCK_OPS:
    case BPF_PROG_TYPE_SK_SKB:
    case BPF_PROG_TYPE_SK_MSG:
    case BPF_PROG_TYPE_PERF_EVENT:
    case BPF_PROG_TYPE_TRACEPOINT:
    case BPF_PROG_TYPE_EXT:
    case BPF_PROG_TYPE_SYSCALL:
        return 1;
    default:
        return 0;
    }
}

static __always_inline int guard_request(int cmd,union bpf_attr *attr,int ret) {
    // This hook runs before verification. A record describes an attempt,
    // never proof of installation. Preserve hearthd and PID 1 cgroup unit
    // sandboxing while auditing and blocking unauthorized BPF program loads,
    // protected map/link/prog ID lookups, and link/attach/obj tampering
    // outside a signed maintenance transition window (QS-1D / RC-09).
    struct task_struct *task = bpf_get_current_task_btf();
    if (cmd==BPF_PROG_LOAD) {
        if (daemon_task(task)) return ret;
        __u32 type=attr->prog_type;
        if (task->tgid==1 && is_cgroup_bpf_prog(type)) return ret;
        __u32 uid = (__u32)bpf_get_current_uid_gid();
        if (is_audited_bpf_prog(type)) {
            struct frame e={};
            current(&e,MODULE);
            e.reason=BPF_ACTIVITY;
            emit(&e);
        }
        // Root container runtimes (runc/crun/Docker/Podman) require cgroup v2
        // device-filter BPF programs; these cannot inspect or tamper with hearthd.
        if (uid==0 && type==BPF_PROG_TYPE_CGROUP_DEVICE) return ret;
        if (!ret && self_guard_active(task)) {
            return refuse(MODULE,SELF_DEFENSE);
        }
        return ret;
    }
    if (ret) return ret;
    if (cmd==BPF_MAP_GET_FD_BY_ID || cmd==BPF_LINK_GET_FD_BY_ID || cmd==BPF_PROG_GET_FD_BY_ID) {
        if (!self_guard_active(task)) return 0;
        struct protected_key key = cmd==BPF_MAP_GET_FD_BY_ID ?
            (struct protected_key){1,attr->map_id} :
            cmd==BPF_LINK_GET_FD_BY_ID ?
            (struct protected_key){2,attr->link_id} :
            (struct protected_key){3,attr->prog_id};
        if (bpf_map_lookup_elem(&protected_bpf_objs,&key)) {
            return refuse(WRITE,SELF_DEFENSE);
        }
        return 0;
    }
    if (cmd==BPF_LINK_CREATE || cmd==BPF_LINK_UPDATE || cmd==BPF_LINK_DETACH ||
        cmd==BPF_PROG_ATTACH || cmd==BPF_PROG_DETACH || cmd==BPF_OBJ_GET) {
        if (task->tgid==1) return 0;
        if ((__u32)bpf_get_current_uid_gid()==0 &&
            ((cmd==BPF_LINK_CREATE && attr->link_create.attach_type==BPF_CGROUP_DEVICE) ||
             ((cmd==BPF_PROG_ATTACH || cmd==BPF_PROG_DETACH) && attr->attach_type==BPF_CGROUP_DEVICE)))
            return 0;
        if (self_guard_active(task)) {
            return refuse(WRITE,SELF_DEFENSE);
        }
    }
    return 0;
}

// Compare only administrator-selected, descriptor-pinned identities. Check
// the parent as well for replacement and creation of configuration files.
// Do not put the mutable ledger or runtime state behind a former daemon PID.
#define PROTECT_FULL 1u
#define PROTECT_RENAME_ONLY 2u

static __always_inline __u32 protected_inode_flag(struct inode *node) {
    if (!node) return 0;
    struct anchor key={.ino=node->i_ino,.dev=inode_dev_id(node)};
    __u32 *flag = bpf_map_lookup_elem(&protected_disk,&key);
    return flag ? *flag : 0;
}
static __always_inline int protected_inode(struct inode *node) {
    __u32 flag = protected_inode_flag(node);
    return flag != 0 && flag != PROTECT_RENAME_ONLY;
}
static __always_inline int protected_path(struct dentry *d) {
    if (!d) return 0;
    if (protected_inode(d->d_inode)) return 1;
    struct dentry *parent=d->d_parent;
    return parent && protected_inode(parent->d_inode);
}
static __always_inline int protected_rename_target(struct dentry *d) {
    if (!d) return 0;
    if (protected_inode_flag(d->d_inode) != 0) return 1;
    struct dentry *parent=d->d_parent;
    return parent && protected_inode(parent->d_inode);
}
static __always_inline int disk_deny(struct dentry *d,__u32 kind) {
    return armed() && protected_path(d) ? refuse(kind,SELF_DEFENSE) : 0;
}
SEC("lsm/file_open")
int BPF_PROG(guard_open, struct file *file, int ret) {
    (void)ctx;
    if (ret || (!(file->f_mode & FMODE_WRITE) && !(file->f_flags & O_TRUNC)) ||
        (file->f_inode->i_mode & IFMT)!=IFREG) return ret;
    return disk_deny(file->f_path.dentry,WRITE);
}
SEC("lsm/path_unlink")
int BPF_PROG(guard_unlink, const struct path *dir, struct dentry *d, int ret) {
    (void)ctx;(void)dir;
    return ret ? ret : disk_deny(d,UNLINK);
}
SEC("lsm/path_rename")
int BPF_PROG(guard_rename, const struct path *from, struct dentry *old,
             const struct path *to,struct dentry *dest,unsigned int flags,int ret) {
    (void)ctx;(void)from;(void)to;(void)flags;
    if (ret) return ret;
    return armed() && (protected_rename_target(old) || protected_rename_target(dest)) ? refuse(RENAME,SELF_DEFENSE) : 0;
}
SEC("lsm/path_truncate")
int BPF_PROG(guard_truncate, const struct path *p, int ret) {
    (void)ctx;
    return ret ? ret : disk_deny(p->dentry,TRUNCATE);
}
SEC("lsm/file_truncate")
int BPF_PROG(guard_file_truncate, struct file *file, int ret) {
    (void)ctx;
    return ret ? ret : disk_deny(file->f_path.dentry,TRUNCATE);
}
SEC("lsm/path_rmdir")
int BPF_PROG(guard_rmdir,const struct path *dir,struct dentry *d,int ret) {
    (void)ctx;(void)dir;
    if (ret) return ret;
    return armed() && protected_rename_target(d) ? refuse(UNLINK,SELF_DEFENSE) : 0;
}
SEC("lsm/path_link")
int BPF_PROG(guard_link,struct dentry *src,const struct path *dir,struct dentry *dest,int ret) {
    (void)ctx;(void)dir;
    if (ret) return ret;
    return armed() && (protected_path(src) || protected_path(dest)) ? refuse(WRITE,SELF_DEFENSE) : 0;
}
SEC("lsm/inode_create")
int BPF_PROG(guard_create,struct inode *dir,struct dentry *d,unsigned short mode,int ret) {
    (void)ctx;(void)d;(void)mode;
    if (ret) return ret;
    return armed() && protected_inode(dir) ? refuse(WRITE,SELF_DEFENSE) : 0;
}
SEC("lsm/inode_symlink")
int BPF_PROG(guard_symlink,struct inode *dir,struct dentry *d,const char *old,int ret) {
    (void)ctx;(void)d;(void)old;
    if (ret) return ret;
    return armed() && protected_inode(dir) ? refuse(WRITE,SELF_DEFENSE) : 0;
}
SEC("lsm/inode_mkdir")
int BPF_PROG(guard_mkdir3,struct inode *dir,struct dentry *d,unsigned short mode,int ret) {
    (void)ctx;(void)d;(void)mode;
    if (ret) return ret;
    return armed() && protected_inode(dir) ? refuse(WRITE,SELF_DEFENSE) : 0;
}
SEC("lsm/inode_mknod")
int BPF_PROG(guard_mknod4,struct inode *dir,struct dentry *d,unsigned short mode,unsigned int dev,int ret) {
    (void)ctx;(void)d;(void)mode;(void)dev;
    if (ret) return ret;
    return armed() && protected_inode(dir) ? refuse(WRITE,SELF_DEFENSE) : 0;
}
static __always_inline int setattr_deny(struct dentry *d, struct iattr *attr, int ret) {
    if (ret || !attr || !(attr->ia_valid & (1u | 2u | 4u | 8u))) return ret;
    if (!armed()) return 0;
    if (protected_path(d)) return refuse(WRITE,SELF_DEFENSE);
    // Deny mode/uid/gid changes on PROTECT_RENAME_ONLY ancestor dirs while
    // leaving child creation and mtime/atime updates allowed.
    if ((attr->ia_valid & (1u | 2u | 4u)) && protected_rename_target(d))
        return refuse(WRITE,SELF_DEFENSE);
    return 0;
}
SEC("lsm/inode_setattr")
int BPF_PROG(guard_setattr3,void *idmap,struct dentry *d,struct iattr *attr,int ret) {
    (void)ctx;(void)idmap;
    return setattr_deny(d,attr,ret);
}
SEC("lsm/inode_setattr")
int BPF_PROG(guard_setattr2,struct dentry *d,struct iattr *attr,int ret) {
    (void)ctx;
    return setattr_deny(d,attr,ret);
}
static __always_inline int xattr_deny(struct dentry *d, int ret) {
    if (ret) return ret;
    return armed() && protected_rename_target(d) ? refuse(WRITE,SELF_DEFENSE) : 0;
}
SEC("lsm/inode_setxattr")
int BPF_PROG(guard_setxattr6,void *idmap,struct dentry *d,const char *name,const void *value,unsigned long size,int flags,int ret) {
    (void)ctx;(void)idmap;(void)name;(void)value;(void)size;(void)flags;
    return xattr_deny(d,ret);
}
SEC("lsm/inode_setxattr")
int BPF_PROG(guard_setxattr5,struct dentry *d,const char *name,const void *value,unsigned long size,int flags,int ret) {
    (void)ctx;(void)name;(void)value;(void)size;(void)flags;
    return xattr_deny(d,ret);
}
SEC("lsm/inode_removexattr")
int BPF_PROG(guard_removexattr3,void *idmap,struct dentry *d,const char *name,int ret) {
    (void)ctx;(void)idmap;(void)name;
    return xattr_deny(d,ret);
}
SEC("lsm/inode_removexattr")
int BPF_PROG(guard_removexattr2,struct dentry *d,const char *name,int ret) {
    (void)ctx;(void)name;
    return xattr_deny(d,ret);
}

SEC("lsm/bpf")
int BPF_PROG(guard_bpf4,int cmd,union bpf_attr *attr,unsigned int size,_Bool kernel,int ret) {
    (void)ctx;(void)size;
    return kernel ? ret : guard_request(cmd,attr,ret);
}
SEC("lsm/bpf")
int BPF_PROG(guard_bpf3,int cmd,union bpf_attr *attr,unsigned int size,int ret) {
    (void)ctx;(void)size;
    return guard_request(cmd,attr,ret);
}

SEC("lsm/task_kill")
int BPF_PROG(guard_signal,struct task_struct *target,void *info,int sig,void *cred,int ret) {
    (void)ctx;(void)info;(void)cred;
    if (ret || !sig || !armed() || !is_protected_task(target)) return ret;
    return refuse(PTRACE,SELF_DEFENSE);
}

SEC("lsm/ptrace_access_check")
int BPF_PROG(guard_trace,struct task_struct *target,unsigned int mode,int ret) {
    (void)ctx;
    if (ret || !(mode&PTRACE_MODE_ATTACH)) return ret;
    struct task_struct *task = bpf_get_current_task_btf();
    if (daemon_task(target))
        return self_guard_active(task) ? refuse(PTRACE,SELF_DEFENSE) : 0;
    if (!armed() || !is_protected_task(target)) return 0;
    return refuse(PTRACE,SELF_DEFENSE);
}
