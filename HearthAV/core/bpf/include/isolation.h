// SPDX-License-Identifier: GPL-2.0-only
#pragma once
static __always_inline void observe(__u32 bit) {
    __u32 key = 0;
    struct self_cfg *cfg = bpf_map_lookup_elem(&self_protect_cfg, &key);
    if (!cfg || cfg->daemon != (bpf_get_current_pid_tgid() >> 32)) return;
    __u32 *seen = bpf_map_lookup_elem(&observed, &key);
    if (seen) *seen |= bit;
    if (bit==OBSERVED_SOCK) {
        __u64 *start=bpf_map_lookup_elem(&daemon_start,&key);
        struct task_struct *task=bpf_get_current_task_btf();
        if (start) *start=task->group_leader->start_boottime;
    }
}

static __always_inline struct proc_lineage *actor(void) {
    struct task_struct *task = bpf_get_current_task_btf();
    struct process_key key = {task->group_leader->start_boottime,task->tgid,0};
    return bpf_map_lookup_elem(&proc_lineage_map,&key);
}
static __always_inline int isolated(void) {
    __u32 zero = 0;
    __u32 *active = bpf_map_lookup_elem(&quarantine_active, &zero);
    if (!active || !*active) return 0;
    __u64 id = bpf_get_current_cgroup_id();
    if (bpf_map_lookup_elem(&quarantine_cgroup_map,&id)) return 1;
    struct proc_lineage *p = actor();
    return p && bpf_map_lookup_elem(&quarantine_lineage_map,&p->root);
}

static __noinline int refuse(__u32 kind, __u32 reason) {
    if (monitored()) {
        struct frame e = {};
        current(&e,kind);
        e.reason = reason;
        emit(&e);
    }
    return -EPERM;
}

static __always_inline int zones_are_active(void) {
    __u32 zero = 0;
    __u32 *active = bpf_map_lookup_elem(&zones_active, &zero);
    return active && *active;
}

// Online test zones and quarantined processes must not escape via AF_UNIX.
// Block AF_UNIX connections and sends regardless of path, socket type or abstract name.
// Matching only /run/systemd/resolve/io.systemd.Resolve would miss aliases,
// datagram sendto and previously connected or transferred descriptors.
static __always_inline int unix_zone(struct socket *s) {
    struct sock *sk = s->sk;
    if (!sk || sk->__sk_common.skc_family != 1) return 0;
    if (isolated()) return 1;
    if (!zones_are_active()) return 0;
    __u64 id = bpf_get_current_cgroup_id();
    if (bpf_map_lookup_elem(&agent_cgroups, &id)) return 1;
    struct proc_lineage *p = actor();
    return p && p->zone;
}
