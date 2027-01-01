// SPDX-License-Identifier: GPL-2.0-only
// HearthWall's optional hooks run in addition to net_lsm. A refusal from
// another program is final. Only a matching, short-lived administrator-
// enabled restriction can deny a send; no packet waits on userspace.
#include "include/wall.h"

// Observations are local to one enrolled UID and exact process lifetime.
// They never grant authority, cross a UID boundary or alter a previous
// LSM verdict. Missing/evicted state simply omits the corresponding hint.
static __always_inline void hw_mark(__u64 flag) {
    if (!(hw_revision() & 3) || !monitored()) return;
    struct task_struct *task = bpf_get_current_task_btf();
    struct process_key key = {task->group_leader->start_boottime,task->tgid,
        (__u32)bpf_get_current_uid_gid()};
    if (!bpf_map_update_elem(&hw_taints,&key,&flag,BPF_NOEXIST)) return;
    __u64 *seen = bpf_map_lookup_elem(&hw_taints,&key);
    if (seen && (*seen & flag) != flag) __sync_fetch_and_or(seen,flag);
}

SEC("lsm/mmap_file")
int BPF_PROG(wall_mmap,struct file *file,unsigned long reqprot,
             unsigned long prot,unsigned long flags,int ret) {
    (void)ctx; (void)reqprot; (void)flags;
    // mmap_file accepts a null file pointer. Compare a scalar copy like
    // the file guard to avoid a verifier assumption about BTF arguments.
    __u64 addr = 0;
    if (ret || !(prot & PROT_EXEC) || bpf_probe_read_kernel(&addr,sizeof(addr),&file))
        return ret;
    if (!addr) {
        hw_mark(HW_ANON_EXEC);
        return ret;
    }
    if (!monitored()) return ret;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode || BPF_CORE_READ(inode, i_uid.val) < HEARTH_USER_UID_MIN) return ret;
    __u32 uid = (__u32)bpf_get_current_uid_gid();
    __u32 dev = inode_dev_id(inode);
    struct origin_key okey = {
        {BPF_CORE_READ(inode, i_ino), dev, BPF_CORE_READ(inode, i_generation)}, uid, 0
    };
    struct hint *hit = bpf_map_lookup_elem(&origins, &okey);
    __u64 now = bpf_ktime_get_ns();
    if (hit && hit->producer != 0 && recent(now, hit->ts, 900)) {
        struct task_struct *task = bpf_get_current_task_btf();
        struct proc_lineage *parent_l = actor();
        struct task_taint init = {
            .root = (parent_l && parent_l->uid == uid)
                ? parent_l->root
                : (task->group_leader->start_boottime ^ ((__u64)task->tgid << 32)),
            .uid = uid,
            .zone = (parent_l && parent_l->uid == uid) ? parent_l->zone : 0,
            .flags = ((parent_l && parent_l->uid == uid) ? parent_l->flags : 0) | DOWNLOAD_ORIGIN,
        };
        struct task_struct *leader = task ? task->group_leader : 0;
        struct task_taint *tt = leader ? bpf_task_storage_get(&task_taint_storage, leader, &init, BPF_LOCAL_STORAGE_GET_F_CREATE) : 0;
        if (tt && tt->uid == uid && !(tt->flags & DOWNLOAD_ORIGIN))
            tt->flags |= DOWNLOAD_ORIGIN;
        hw_mark(HW_USER_IMAGE);
        if (telemetry_allow(RATE_MEM, 16)) {
            struct frame e = {};
            current(&e, MPROTECT);
            e.ino = okey.inode.ino;
            e.dev = dev;
            e.generation = okey.inode.generation;
            e.category = DOWNLOAD;
            emit(&e);
        }
    }
    return ret;
}

SEC("lsm/file_mprotect")
int BPF_PROG(wall_mprotect,struct vm_area_struct *vma,unsigned long reqprot,
             unsigned long prot,int ret) {
    (void)ctx; (void)reqprot;
    if (!ret && (prot & PROT_EXEC) && !vma->vm_file) hw_mark(HW_ANON_EXEC);
    return ret;
}

SEC("lsm/task_fix_setuid")
int BPF_PROG(wall_setuid,struct cred *next,const struct cred *old,int flags,int ret) {
    (void)ctx; (void)flags;
    if (!ret && old->euid.val && !next->euid.val) hw_mark(HW_PRIVILEGE);
    return ret;
}

SEC("lsm/file_receive")
int BPF_PROG(wall_receive,struct file *file,int ret) {
    (void)ctx;
    if (ret || !(hw_revision() & 3) || !monitored() ||
        (file->f_inode->i_mode & 0170000) != 0140000 ||
        file->f_inode->i_sb->s_magic != SOCKFS_MAGIC) return ret;
    // Stamp HW_FD_RECEIVED on the received socket only (never permanently onto
    // per-task hw_taints, which would allow SCM_RIGHTS self-poisoning).
    struct socket *sock = file->private_data;
    struct sock *sk = BPF_CORE_READ(sock,sk);
    if (!sk) return ret;
    __u16 family = BPF_CORE_READ(sk,__sk_common.skc_family);
    if (family == 2 || family == 10) {
        __u64 sk_key = (__u64)(unsigned long)sk;
        __u64 ts = bpf_ktime_get_boot_ns();
        bpf_map_update_elem(&hw_received_sk,&sk_key,&ts,BPF_ANY);
    }
    return ret;
}

static __always_inline __u32 hw_tags(struct task_struct *task,struct inode *exe,__u32 uid) {
    struct process_key key = {task->group_leader->start_boottime,task->tgid,uid};
    __u64 *seen = bpf_map_lookup_elem(&hw_taints,&key);
    __u32 flags = seen ? *seen : 0;
    if (task->ptrace) flags |= HW_TRACED;
    if (!exe->i_nlink) flags |= HW_DELETED_IMAGE;
    if (exe->i_uid.val || (exe->i_mode & 0022)) flags |= HW_USER_IMAGE;
    if (task->flags & 0x10) flags |= HW_IO_WORKER; // PF_IO_WORKER
    return flags;
}

static __always_inline int hw_destination(struct sock *sk, const void *name, int len,
                                          const struct hw_rule *rule) {
    struct dns_key peer = {.family=sk->__sk_common.skc_family};
    __be16 port = sk->__sk_common.skc_dport;
    if (name && len) {
        struct { __u16 family; __be16 port; } head = {};
        if (len < 4 || bpf_probe_read_kernel(&head,4,name)) return 0;
        if (!head.family && peer.family == 2) head.family = 2;
        peer.family = head.family;
        port = head.port;
        if (peer.family == 2) {
            if (len < 16 || bpf_probe_read_kernel(peer.ip,4,name+4)) return 0;
        } else if (peer.family == 10) {
            if (len < 24 || bpf_probe_read_kernel(peer.ip,16,name+8)) return 0;
        } else return 0;
    } else if (peer.family == 2) {
        __be32 ip = sk->__sk_common.skc_daddr;
        __builtin_memcpy(peer.ip,&ip,4);
    } else if (bpf_probe_read_kernel(peer.ip,16,&sk->__sk_common.skc_v6_daddr)) return 0;
    normalize(&peer);
    __u8 proto = sk->sk_protocol == 262 ? 6 : (__u8)sk->sk_protocol;
    return hw_target(rule,peer.family,proto,bpf_ntohs(port),peer.ip);
}

static __always_inline int hw_covert_protocol(__u16 type, __u16 protocol) {
    if ((type & 15) == 3) return 1; // SOCK_RAW
    return protocol == 1 || protocol == 58 || protocol == 47 ||
           protocol == 132 || protocol == 50 || protocol == 4 || protocol == 41;
}

static __always_inline int hw_socket(struct socket *sock, const void *name, int len, int connect) {
    __u32 revision = hw_revision();
    if (!(revision & 3)) return 0;
    struct sock *sk = sock->sk;
    if (!sk || (sk->__sk_common.skc_family != 2 && sk->__sk_common.skc_family != 10)) return 0;
    if (hw_covert_protocol((__u16)sock->type, sk->sk_protocol)) {
        // Audit covert non-TCP/UDP protocols (ICMP/ICMPv6/GRE/SCTP/ESP/IPIP/SOCK_RAW)
        // without blocking ordinary desktop SOCK_DGRAM ping.
        hw_mark(HW_RAW_SOCKET);
        return 0;
    }
    if (!((sock->type == 1 && (sk->sk_protocol == 6 || sk->sk_protocol == 262)) ||
          (sock->type == 2 && sk->sk_protocol == 17))) return 0;
    // Ignore caller-supplied msg_name on established TCP sockets (skc_dport != 0);
    // only unconnected TCP (e.g., MSG_FASTOPEN) honors msg_name.
    if (!connect && (sock->type & 15) == 1 && sk->__sk_common.skc_dport != 0) {
        name = NULL;
        len = 0;
    }
    struct hw_identity *id = bpf_sk_storage_get(&hw_identity,sk,0,0);
    __u32 uid = bpf_get_current_uid_gid();
    struct task_struct *task = bpf_get_current_task_btf();
    struct mm_struct *mm = task->mm;
    struct file *image = mm ? mm->exe_file : 0;
    struct inode *exe = image ? image->f_inode : 0;
    __u64 cg = bpf_get_current_cgroup_id();
    const struct cred *cred = task->real_cred;
    int changed = cred->euid.val != uid || cred->fsuid.val != uid;
    if (changed) hw_mark(HW_CREDENTIALS);
    __u32 exe_dev = exe ? inode_dev_id(exe) : 0;
    if (!id) {
        // A connected send on an accepted server socket is not evidence
        // that this process initiated the connection. A named TCP send
        // includes Fast Open. Never tap data from another account.
        if ((!connect && sock->type == 1 && (!name || !len)) ||
            changed || !exe || uid != sk->sk_uid.val || !monitored()) return 0;
        struct hw_identity initial = {.uid=uid, .pid=task->tgid,
            .start=task->group_leader->start_boottime, .cgroup=cg,
            .exe={exe->i_ino,exe_dev,exe->i_generation}};
        initial.lineage = initial.start ^ ((__u64)initial.pid << 32);
        struct proc_lineage *actor_id = actor();
        if (actor_id && actor_id->uid == uid) {
            initial.lineage = actor_id->root;
            initial.taint_flags = actor_id->flags;
        }
        id = bpf_sk_storage_get(&hw_identity,sk,&initial,BPF_LOCAL_STORAGE_GET_F_CREATE);
        if (!id) {
            HW_COUNT(unattributed);
            return 0;
        }
    }
    // Apply any pending per-socket SCM_RIGHTS receipt mark to this socket only.
    __u64 sk_key = (__u64)(unsigned long)sk;
    if (bpf_map_lookup_elem(&hw_received_sk,&sk_key)) {
        bpf_map_delete_elem(&hw_received_sk,&sk_key);
        if ((id->taint_flags & HW_FD_RECEIVED) != HW_FD_RECEIVED)
            __sync_fetch_and_or(&id->taint_flags,HW_FD_RECEIVED);
    }
    int mismatch = changed || !exe || id->uid != uid || uid != sk->sk_uid.val || id->cgroup != cg ||
        id->pid != (__u32)task->tgid || id->start != task->group_leader->start_boottime ||
        id->exe.ino != exe->i_ino || id->exe.dev != exe_dev ||
        id->exe.generation != exe->i_generation;
    if (mismatch) {
        struct proc_lineage *cur_actor = actor();
        int same_lineage = !changed && exe && id->uid == uid && uid == sk->sk_uid.val &&
            id->cgroup == cg && id->exe.ino == exe->i_ino && id->exe.dev == exe_dev &&
            id->exe.generation == exe->i_generation &&
            cur_actor && cur_actor->uid == uid && cur_actor->root == id->lineage;
        if (!id->shared) HW_COUNT(shared);
        if (same_lineage && id->shared != 2) {
            id->shared = 1;
        } else {
            id->shared = 2;
        }
    }
    // Sharing suppresses cross-lineage identity mutation, never active enforcement.
    // Guard atomic OR with read-check to avoid cache-line contention (B3-11).
    if (id->shared <= 1) {
        __u32 tags = hw_tags(task,exe,uid);
        if (tags && (id->taint_flags & tags) != tags)
            __sync_fetch_and_or(&id->taint_flags,tags);
    }
    const struct hw_rule *rule = hw_policy(id,revision,id->cookie);
    if (rule && rule->action == HW_DENY && hw_destination(sk,name,len,rule)) {
        HW_COUNT(denied);
        return -EPERM;
    }
    if (mismatch) {
        struct hw_identity cur = {.uid=uid, .start=task->group_leader->start_boottime};
        const struct hw_rule *cur_rule = hw_policy(&cur,revision,id->cookie);
        if (cur_rule && cur_rule->action == HW_DENY && hw_destination(sk,name,len,cur_rule)) {
            HW_COUNT(denied);
            return -EPERM;
        }
    }
    return 0;
}

SEC("lsm/socket_connect")
int BPF_PROG(wall_connect,struct socket *sock,void *name,int len,int ret) {
    (void)ctx;
    return ret ? ret : hw_socket(sock,name,len,1);
}

SEC("lsm/socket_sendmsg")
int BPF_PROG(wall_send,struct socket *sock,struct msghdr *msg,int size,int ret) {
    (void)ctx; (void)size;
    return ret ? ret : hw_socket(sock,msg->msg_name,msg->msg_namelen,0);
}

// Strict, supervised jobs only. Preserve Unix sockets, ordinary transports,
// ping sockets and networking tools outside administrator-bound job leaves.
SEC("lsm/socket_create")
int BPF_PROG(wall_create,int family,int type,int protocol,int kern,int ret) {
    (void)ctx;
    __u32 mode = hw_revision() & 3;
    if (ret || kern || !mode) return ret;
    int ip = family == 2 || family == 10;
    int covert = ip && hw_covert_protocol((__u16)type, (__u16)protocol);
    int ping_dgram = ip && (type & 15) == 2 && (protocol == 1 || protocol == 58);
    if (!(family == 17 || family == 44 || family == 40 || family == 31 || covert ||
          (family == 16 && (protocol == 6 || protocol == 12)))) return 0;
    hw_mark(HW_RAW_SOCKET);
    // Never block ordinary desktop SOCK_DGRAM ping.
    if (ping_dgram) return 0;
    __u64 cg = bpf_get_current_cgroup_id();
    if (mode != HW_STRICT || !monitored() || !bpf_map_lookup_elem(&agent_cgroups,&cg)) return 0;
    HW_COUNT(refused_family);
    return -EPERM;
}
