// SPDX-License-Identifier: GPL-2.0-only
// HearthWall's optional hooks run in addition to net_lsm. A refusal from
// another program is final. Only a matching, short-lived administrator-
// enabled restriction can deny a send; no packet waits on userspace.
#include "include/wall.h"

static __always_inline int hw_destination(struct sock *sk, const void *name, int len,
                                          const struct hw_rule *rule) {
    struct dns_key peer = {.family=sk->__sk_common.skc_family};
    __be16 port = sk->__sk_common.skc_dport;
    if (name && len) {
        struct { __u16 family; __be16 port; } head = {};
        if (len < 4 || bpf_probe_read_kernel(&head,4,name)) return 0;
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
    return hw_target(rule,peer.family,sk->sk_protocol,bpf_ntohs(port),peer.ip);
}

static __always_inline int hw_socket(struct socket *sock, const void *name, int len, int connect) {
    __u32 revision = hw_revision();
    if (!(revision & 3)) return 0;
    struct sock *sk = sock->sk;
    if (!sk || (sk->__sk_common.skc_family != 2 && sk->__sk_common.skc_family != 10) ||
        !((sock->type == 1 && sk->sk_protocol == 6) ||
          (sock->type == 2 && sk->sk_protocol == 17))) return 0;
    struct hw_identity *id = bpf_sk_storage_get(&hw_identity,sk,0,0);
    if (id && id->shared) return 0;
    __u32 uid = bpf_get_current_uid_gid();
    struct task_struct *task = bpf_get_current_task_btf();
    struct mm_struct *mm = task->mm;
    struct file *image = mm ? mm->exe_file : 0;
    struct inode *exe = image ? image->f_inode : 0;
    __u64 cg = bpf_get_current_cgroup_id();
    if (!id) {
        // A connected send on an accepted server socket is not evidence
        // that this process initiated the connection. A named TCP send
        // includes Fast Open. Never tap data from another account.
        if ((!connect && sock->type == 1 && (!name || !len)) ||
            !exe || uid != sk->sk_uid.val || !monitored()) return 0;
        struct hw_identity initial = {.uid=uid, .pid=task->tgid,
            .start=task->group_leader->start_boottime, .cgroup=cg,
            .exe={exe->i_ino,exe->i_sb->s_dev,exe->i_generation}};
        struct proc_lineage *actor_id = actor();
        if (actor_id && actor_id->uid == uid) {
            initial.lineage = actor_id->root;
            initial.taint_flags = actor_id->flags;
        }
        // A positive zone is authoritative only for a bound leaf, never
        // purely inherited or inferred from a process name.
        __u32 *zone = bpf_map_lookup_elem(&agent_cgroups,&cg);
        if (zone) {
            initial.zone = *zone;
            initial.taint_flags |= AGENT_LINEAGE;
        }
        id = bpf_sk_storage_get(&hw_identity,sk,&initial,BPF_LOCAL_STORAGE_GET_F_CREATE);
        if (!id) {
            HW_COUNT(unattributed);
            return 0;
        }
    }
    if (!exe || id->uid != uid || uid != sk->sk_uid.val || id->cgroup != cg ||
        id->pid != (__u32)task->tgid || id->start != task->group_leader->start_boottime ||
        id->exe.ino != exe->i_ino || id->exe.dev != exe->i_sb->s_dev ||
        id->exe.generation != exe->i_generation) {
        id->shared = 1;
        HW_COUNT(shared);
        return 0;
    }
    const struct hw_rule *rule = hw_policy(id,revision,id->cookie);
    if (rule && rule->action == HW_DENY && hw_destination(sk,name,len,rule)) {
        HW_COUNT(denied);
        return -EPERM;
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
    if (ret || kern || (hw_revision() & 3) != HW_STRICT) return ret;
    int ip = family == 2 || family == 10;
    int tunnel = protocol == 4 || protocol == 41 || protocol == 47 || protocol == 50;
    int raw = ip && ((type & 15) == 3 || tunnel);
    if (!(family == 17 || family == 44 || family == 40 || family == 31 || raw ||
          (family == 16 && (protocol == 6 || protocol == 12)))) return 0;
    __u64 cg = bpf_get_current_cgroup_id();
    if (!monitored() || !bpf_map_lookup_elem(&agent_cgroups,&cg)) return 0;
    HW_COUNT(refused_family);
    return -EPERM;
}
