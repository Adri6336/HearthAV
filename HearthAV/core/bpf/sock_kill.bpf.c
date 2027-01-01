// SPDX-License-Identifier: GPL-2.0-only
// Iterators run only on explicit reads. Do not trust inherited socket users or
// cached process IDs to determine ownership; match kernel cgroup membership.
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to=record)
struct bpf_iter_meta { struct seq_file *seq; };
struct bpf_prog_aux { __u32 id; };
struct bpf_prog { struct bpf_prog_aux *aux; };
struct bpf_iter__task { struct bpf_iter_meta *meta; struct task_struct *task; };
struct bpf_iter__bpf_prog { struct bpf_iter_meta *meta; struct bpf_prog *prog; };
struct bpf_iter__tcp { struct bpf_iter_meta *meta; struct sock_common *sk_common; };
struct bpf_iter__udp { struct bpf_iter_meta *meta; struct udp_sock *udp_sk; };
#pragma clang attribute pop

SEC("iter/task")
int audit_tasks(struct bpf_iter__task *it) {
    struct task_struct *task = it->task;
    if (task && task->pid == task->tgid) {
        __u32 pid = task->tgid;
        bpf_seq_write(it->meta->seq,&pid,sizeof(pid));
    }
    return 0;
}
struct sibling_task_rec { __u64 start; __u32 pid, uid; };
_Static_assert(sizeof(struct sibling_task_rec) == 16, "sibling task record ABI");
SEC("iter/task")
int audit_task_starts(struct bpf_iter__task *it) {
    struct task_struct *task = it->task;
    if (!task || task->pid != task->tgid || task->tgid <= 1 || !task->mm ||
        task->exit_state || (task->flags & 4)) return 0; // PF_EXITING
    const struct cred *cred = task->real_cred;
    if (!cred) return 0;
    struct sibling_task_rec row = {
        .start = task->start_boottime,
        .pid = task->tgid,
        .uid = cred->uid.val,
    };
    if (row.start)
        bpf_seq_write(it->meta->seq,&row,sizeof(row));
    return 0;
}
// This optional iterator is loaded on demand for a Strict escalation.
// It has no maps or side effects. A targeted link requests a single
// leader. Never round start_boottime to the ticks exported by procfs.
struct hw_task_record { __u64 start, cgroup; __u32 uid, pid; };
_Static_assert(sizeof(struct hw_task_record) == 24, "HearthWall task ABI");
SEC("iter/task")
int hw_verify_task(struct bpf_iter__task *it) {
    struct task_struct *task = it->task;
    if (!task || task->pid != task->tgid || task->tgid <= 1 || !task->mm ||
        task->exit_state || (task->flags & 4)) return 0; // PF_EXITING
    const struct cred *cred = task->real_cred;
    if (!cred) return 0;
    __u32 uid = cred->uid.val;
    if (uid < HEARTH_USER_UID_MIN || uid >= HEARTH_USER_UID_MAX_EXCL || uid != cred->euid.val ||
        uid != cred->suid.val || uid != cred->fsuid.val) return 0;
    struct hw_task_record row = {
        .start=task->start_boottime,.uid=uid,.pid=task->tgid,
        .cgroup=BPF_CORE_READ(task,cgroups,dfl_cgrp,kn,id)
    };
    if (row.cgroup > 1 && row.start)
        bpf_seq_write(it->meta->seq,&row,sizeof(row));
    return 0;
}

SEC("iter/bpf_prog")
int audit_progs(struct bpf_iter__bpf_prog *it) {
    struct bpf_prog *prog = it->prog;
    if (prog) {
        __u32 id = prog->aux->id;
        bpf_seq_write(it->meta->seq,&id,sizeof(id));
    }
    return 0;
}

STATE(sweep_target,__u64);
extern int bpf_sock_destroy(struct sock_common *sk) __ksym __weak;
static __always_inline int terminate(struct bpf_iter_meta *meta,struct sock_common *sk) {
    if (!sk || !bpf_ksym_exists(bpf_sock_destroy)) return 0;
    // TCP_ESTABLISHED (also used by connected UDP). No listen, time-wait or
    // request sockets. Unconnected UDP remains covered by sendmsg policy.
    if ((sk->skc_state != 1 && sk->skc_state != 2 && sk->skc_state != 8) || !sk->skc_dport) return 0;
    struct dns_key key = {.family=sk->skc_family};
    if (key.family == 2) {
        __be32 addr = sk->skc_daddr;
        __builtin_memcpy(key.ip,&addr,4);
    } else if (key.family == 10) {
        if (bpf_probe_read_kernel(key.ip,16,&sk->skc_v6_daddr)) return 0;
    } else return 0;
    normalize(&key);
    __u64 cg = BPF_CORE_READ((struct sock *)sk,sk_cgrp_data.cgroup,kn,id);
    __u32 zero = 0;
    __u64 *target = bpf_map_lookup_elem(&sweep_target,&zero);
    if (!target || !*target) return 0;
    if (*target == 1) {
        if (!denied_prefix(&key,active_slot())) return 0;
    } else if (*target != cg || !bpf_map_lookup_elem(&quarantine_cgroup_map,&cg)) return 0;
    int result = bpf_sock_destroy(sk);
    bpf_seq_write(meta->seq,&result,sizeof(result));
    return 0;
}
SEC("iter/tcp")
int close_tcp(struct bpf_iter__tcp *it) {
    return terminate(it->meta,it->sk_common);
}
SEC("iter/udp")
int close_udp(struct bpf_iter__udp *it) {
    return terminate(it->meta,(struct sock_common *)it->udp_sk);
}
