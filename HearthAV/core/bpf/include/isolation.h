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
    struct task_struct *task = bpf_get_current_task_btf();
    struct task_struct *leader = task ? task->group_leader : 0;
    struct task_taint *tt = leader ? bpf_task_storage_get(&task_taint_storage, leader, 0, 0) : 0;
    if (tt)
        return bpf_map_lookup_elem(&quarantine_lineage_map, &tt->root) != 0;
    struct proc_lineage *p = actor();
    return p && bpf_map_lookup_elem(&quarantine_lineage_map,&p->root);
}

static __noinline int refuse(__u32 kind, __u32 reason) {
    if (monitored() || reason == SELF_DEFENSE) {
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

static __always_inline __u32 zone_policy_flags(__u32 zone) {
    if (!zone) return 0;
    __u32 *flags = bpf_map_lookup_elem(&zone_flags, &zone);
    return flags ? *flags : 0;
}

// Online test zones and quarantined processes must not escape via AF_UNIX.
// Block AF_UNIX connections and sends regardless of path, socket type or abstract name.
// Matching only /run/systemd/resolve/io.systemd.Resolve would miss aliases,
// datagram sendto and previously connected or transferred descriptors.
// Dev zones explicitly configured with ZONE_FLAG_ALLOW_UNIX may use Landlock-pinned
// AF_UNIX sockets (e.g. Wayland/LSP); quarantined tasks always stay blocked.
static __always_inline int unix_zone(struct socket *s) {
    struct sock *sk = s->sk;
    if (!sk || sk->__sk_common.skc_family != 1) return 0;
    if (isolated()) return 1;
    if (!zones_are_active()) return 0;
    __u64 id = bpf_get_current_cgroup_id();
    __u32 *z = bpf_map_lookup_elem(&agent_cgroups, &id);
    __u32 zone = z ? *z : 0;
    if (!zone) {
        struct proc_lineage *p = actor();
        zone = p ? p->zone : 0;
    }
    if (!zone) return 0;
    return (zone_policy_flags(zone) & ZONE_FLAG_ALLOW_UNIX) ? 0 : 1;
}
