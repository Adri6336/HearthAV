// SPDX-License-Identifier: GPL-2.0-only
// Load attempts are audited on LSM boots. Object enforcement is opt-in.
// Never treat a caller's FD number as a kernel object ID.
// Only a verified kernel bpf_map ID or an explicit object-ID request is
// comparable with the enrolled inventory. Existing FDs are outside this gate.
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to=record)
struct bpf_map { __u32 id; };
#pragma clang attribute pop
struct protected_key { __u32 kind, id; };
CONFIG(protected_bpf_objs,struct protected_key,__u32,256);
CONFIG(protected_disk,struct anchor,__u32,256);

static __always_inline int armed(void) {
    __u32 key=0;
    struct self_cfg *cfg = bpf_map_lookup_elem(&self_protect_cfg,&key);
    if (!cfg || !cfg->mode) return 0;
    if (cfg->mode==2 && bpf_ktime_get_boot_ns()<cfg->until) return 0;
    // Preserve PID 1 and root recovery. No exception by comm or executable
    // basename, and the daemon is identified by PID and kernel start time.
    struct task_struct *task=bpf_get_current_task_btf();
    return (__u32)bpf_get_current_uid_gid()!=0 && task->tgid!=1 &&
        ((__u32)task->tgid!=cfg->daemon || task->group_leader->start_boottime!=cfg->start);
}
static __always_inline int daemon_task(struct task_struct *t) {
    __u32 key=0;
    struct self_cfg *cfg=bpf_map_lookup_elem(&self_protect_cfg,&key);
    return cfg && (__u32)t->tgid==cfg->daemon && t->group_leader->start_boottime==cfg->start;
}
SEC("lsm/bpf_map")
int BPF_PROG(guard_map,struct bpf_map *map,unsigned int mode,int ret) {
    (void)ctx;
    if (ret || !(mode&2) || !armed()) return ret;
    struct protected_key key = {1,map->id};
    return bpf_map_lookup_elem(&protected_bpf_objs,&key) ? refuse(WRITE,SELF_DEFENSE) : 0;
}
static __always_inline int guard_request(int cmd,union bpf_attr *attr,int ret) {
    // This hook runs before verification. A record describes an attempt,
    // never proof of installation. Include administrators and service UIDs
    // while preserving all prior decisions and emergency recovery access.
    if (cmd==BPF_PROG_LOAD) {
        __u32 zero=0;
        struct self_cfg *cfg=bpf_map_lookup_elem(&self_protect_cfg,&zero);
        if (!cfg || cfg->daemon==(bpf_get_current_pid_tgid() >> 32)) return ret;
        __u32 type=attr->prog_type;
        if (type==BPF_PROG_TYPE_LSM || type==BPF_PROG_TYPE_KPROBE ||
            type==BPF_PROG_TYPE_RAW_TRACEPOINT || type==BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE ||
            type==BPF_PROG_TYPE_TRACING) {
            struct frame e={};
            current(&e,MODULE);
            e.reason=BPF_ACTIVITY;
            emit(&e);
        }
        return ret;
    }
    if (ret || (cmd!=BPF_LINK_GET_FD_BY_ID && cmd!=BPF_PROG_GET_FD_BY_ID) || !armed()) return ret;
    struct protected_key key = cmd==BPF_LINK_GET_FD_BY_ID ?
        (struct protected_key){2,attr->link_id} : (struct protected_key){3,attr->prog_id};
    if (bpf_map_lookup_elem(&protected_bpf_objs,&key)) {
        return refuse(WRITE,SELF_DEFENSE);
    }
    return 0;
}

// Compare only administrator-selected, descriptor-pinned identities. Check
// the parent as well for replacement and creation of configuration files.
// Do not put the mutable ledger or runtime state behind a former daemon PID.
static __always_inline int protected_inode(struct inode *node) {
    if (!node) return 0;
    struct anchor key={.ino=node->i_ino,.dev=node->i_sb->s_dev};
    return bpf_map_lookup_elem(&protected_disk,&key)!=0;
}
static __always_inline int protected_path(struct dentry *d) {
    if (!d) return 0;
    if (protected_inode(d->d_inode)) return 1;
    struct dentry *parent=d->d_parent;
    return parent && protected_inode(parent->d_inode);
}
static __always_inline int disk_deny(struct dentry *d,__u32 kind) {
    return protected_path(d) && armed() ? refuse(kind,SELF_DEFENSE) : 0;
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
    return (protected_path(old) || protected_path(dest)) && armed() ? refuse(RENAME,SELF_DEFENSE) : 0;
}
SEC("lsm/path_truncate")
int BPF_PROG(guard_truncate, const struct path *p, int ret) {
    (void)ctx;
    return ret ? ret : disk_deny(p->dentry,TRUNCATE);
}
SEC("lsm/path_rmdir")
int BPF_PROG(guard_rmdir,const struct path *dir,struct dentry *d,int ret) {
    (void)ctx;(void)dir;
    return ret ? ret : disk_deny(d,UNLINK);
}
SEC("lsm/path_link")
int BPF_PROG(guard_link,struct dentry *src,const struct path *dir,struct dentry *dest,int ret) {
    (void)ctx;(void)dir;
    if (ret) return ret;
    return (protected_path(src) || protected_path(dest)) && armed() ? refuse(WRITE,SELF_DEFENSE) : 0;
}
SEC("lsm/inode_create")
int BPF_PROG(guard_create,struct inode *dir,struct dentry *d,unsigned short mode,int ret) {
    (void)ctx;(void)d;(void)mode;
    if (ret) return ret;
    return protected_inode(dir) && armed() ? refuse(WRITE,SELF_DEFENSE) : 0;
}
SEC("lsm/inode_symlink")
int BPF_PROG(guard_symlink,struct inode *dir,struct dentry *d,const char *old,int ret) {
    (void)ctx;(void)d;(void)old;
    if (ret) return ret;
    return protected_inode(dir) && armed() ? refuse(WRITE,SELF_DEFENSE) : 0;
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
    if (ret || !sig || !armed() || !daemon_task(target)) return ret;
    return refuse(PTRACE,SELF_DEFENSE);
}

SEC("lsm/ptrace_access_check")
int BPF_PROG(guard_trace,struct task_struct *target,unsigned int mode,int ret) {
    (void)ctx;
    if (ret || !(mode&PTRACE_MODE_ATTACH) || !armed() || !daemon_task(target)) return ret;
    return refuse(PTRACE,SELF_DEFENSE);
}
