// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "udp_depth.h"
// An LSM socket hook cannot tell if a bound UDP socket is replying. Correlate
// one named send per thread with the later nftables decision. Never queue or
// alter packets, write a verdict, or retain pointers, packet bytes or payload.
struct udp_attempt {
    struct dns_key peer;
    __u64 when, birth, epoch, cgroup;
    __u32 uid, depth;
    __u16 source, port;
};
STATE(udp_namespace,__u32);
TRACK(udp_attempts,__u64,struct udp_attempt,4096);

static __always_inline void forget_udp(void) {
    __u64 id = bpf_get_current_pid_tgid();
    struct udp_attempt *pending = bpf_map_lookup_elem(&udp_attempts,&id);
    if (!pending) return;
    // Only a matched entry has a required return. A permitted reply can
    // leave an ordinary candidate here and is not evidence of a loss.
    if (pending->depth) {
        struct delivery_stats *stats = delivery_counts();
        if (stats) __sync_fetch_and_add(&stats->udp_lost,1);
    }
    bpf_map_delete_elem(&udp_attempts,&id);
}

static __noinline void remember_udp(struct dns_key *k, __u16 port, __u16 source, __u64 epoch) {
    __u32 zero = 0;
    __u32 *ns = bpf_map_lookup_elem(&udp_namespace,&zero);
    if (!ns || !*ns || !monitored()) return;
    if (service_verdict(k,port,17,active_slot()) == NORMAL) return;
    struct delivery_stats *stats = delivery_counts();
    if (stats) __sync_fetch_and_add(&stats->udp_candidates,1);
    __u64 id = bpf_get_current_pid_tgid();
    struct task_struct *task = bpf_get_current_task_btf();
    struct udp_attempt event = {
        .peer=*k, .port=port, .source=source, .when=bpf_ktime_get_ns(),
        .birth=task->start_boottime, .epoch=epoch,
        .cgroup=bpf_get_current_cgroup_id(), .uid=bpf_get_current_uid_gid()
    };
    if (bpf_map_update_elem(&udp_attempts,&id,&event,BPF_ANY) && stats)
        __sync_fetch_and_add(&stats->udp_store_fail,1);
}

#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to=record)
struct ns_common { unsigned int inum; };
struct net { struct ns_common ns; };
struct nf_hook_state { __u8 hook, pf; struct sock *sk; struct net *net; };
struct sk_buff { unsigned long _nfct; };
struct nft_pktinfo { struct sk_buff *skb; const struct nf_hook_state *state; };
struct nft_table { __u16 family:6; char *name; __u16 udlen; __u8 *udata; };
struct nft_chain { struct nft_table *table; char *name; };
struct nf_hook_ops { unsigned int hooknum; int priority; };
struct nft_base_chain { struct nf_hook_ops ops; struct nft_chain chain; };
union nf_inet_addr { __be32 all[4]; };
union nf_conntrack_man_proto { __be16 all; };
struct nf_conntrack_man { union nf_conntrack_man_proto u; __u16 l3num; };
struct nf_conntrack_tuple {
    struct nf_conntrack_man src;
    struct {
        union nf_inet_addr u3;
        union { __be16 all; } u;
        __u8 protonum;
    } dst;
};
struct nf_conntrack_tuple_hash { struct nf_conntrack_tuple tuple; };
struct nf_conn { struct nf_conntrack_tuple_hash tuplehash[2]; };
#pragma clang attribute pop

// Explicit bounded loop, since some BPF backends lower a long memcmp
// to an unsupported external call even with a constant length.
static __always_inline int byte_diff(const void *a, const void *b, int len) {
    const volatile __u8 *p = a;
    const __u8 *q = b;
    __u32 diff = 0;
#pragma unroll
    for (int i=0; i<len; ++i) diff |= p[i] ^ q[i];
    return diff;
}

static __noinline int owned_output(struct nft_chain *chain) {
    // LOCAL_OUT priority 10, inet avfw, host_output, exact comment TLV.
    struct nft_base_chain *base = (void *)chain - bpf_core_field_offset(struct nft_base_chain,chain);
    if (BPF_CORE_READ(base,ops.hooknum) != 3 || BPF_CORE_READ(base,ops.priority) != 10) return 0;
    struct nft_table *table = BPF_CORE_READ(chain,table);
    if (!table || BPF_CORE_READ_BITFIELD_PROBED(table,family) != 1) return 0;
    char name[sizeof("host_output")], owner[sizeof("avfw")];
    if (bpf_probe_read_kernel(name,sizeof(name),BPF_CORE_READ(chain,name)) ||
        byte_diff(name,"host_output",sizeof(name)) ||
        bpf_probe_read_kernel(owner,sizeof(owner),BPF_CORE_READ(table,name)) ||
        byte_diff(owner,"avfw",sizeof(owner))) return 0;
    char marker[sizeof("\x00\x1dHearthAV unified firewall v1")];
    if (BPF_CORE_READ(table,udlen) != sizeof(marker) ||
        bpf_probe_read_kernel(marker,sizeof(marker),BPF_CORE_READ(table,udata))) return 0;
    return !byte_diff(marker,"\x00\x1dHearthAV unified firewall v1",sizeof(marker));
}

static __noinline int original_udp(struct sk_buff *skb, struct udp_attempt *attempt) {
    // Only IP_CT_NEW in the original direction. No conntrack, invalid,
    // established, related, untracked and reply packets are never reported.
    unsigned long ct = BPF_CORE_READ(skb,_nfct);
    if ((ct & 7) != 2 || !(ct & ~7UL)) return 0;
    struct nf_conn *conn = (void *)(ct & ~7UL);
    const struct nf_conntrack_tuple *tuple = &conn->tuplehash[0].tuple;
    if (BPF_CORE_READ(tuple,dst.protonum) != 17 ||
        BPF_CORE_READ(tuple,src.l3num) != attempt->peer.family ||
        BPF_CORE_READ(tuple,src.u.all) != bpf_htons(attempt->source) ||
        BPF_CORE_READ(tuple,dst.u.all) != bpf_htons(attempt->port)) return 0;
    union nf_inet_addr target = {};
    if (BPF_CORE_READ_INTO(&target,tuple,dst.u3)) return 0;
    return attempt->peer.family == 2 ? !byte_diff(&target,attempt->peer.ip,4) :
                                       !byte_diff(&target,attempt->peer.ip,16);
}

static __always_inline int same_attempt(struct udp_attempt *attempt) {
    __u32 zero = 0;
    struct task_struct *task = bpf_get_current_task_btf();
    __u64 *epoch = bpf_map_lookup_elem(&global_policy_epoch,&zero);
    if (!epoch || *epoch != attempt->epoch || attempt->birth != task->start_boottime ||
        attempt->cgroup != bpf_get_current_cgroup_id() ||
        attempt->uid != (__u32)bpf_get_current_uid_gid()) {
        struct delivery_stats *stats = delivery_counts();
        if (stats) __sync_fetch_and_add(&stats->udp_changed,1);
        return 0;
    }
    if (bpf_ktime_get_ns() - attempt->when > 500000000ULL) {
        struct delivery_stats *stats = delivery_counts();
        if (stats) __sync_fetch_and_add(&stats->udp_expired,1);
        return 0;
    }
    return 1;
}

// Read only packet metadata at entry, then consume the decision at return.
// No pointers cross this boundary and neither program can authorize.
SEC("kprobe/nft_do_chain")
int udp_packet(struct pt_regs *ctx) {
    struct nft_pktinfo *pkt = (void *)(unsigned long)PT_REGS_PARM1(ctx);
    void *priv = (void *)(unsigned long)PT_REGS_PARM2(ctx);

    __u64 id = bpf_get_current_pid_tgid();
    struct udp_attempt *pending = bpf_map_lookup_elem(&udp_attempts,&id);
    if (!pending) return 0;
    // Another chain can run inside the verified host output hook on the
    // same thread. Pair its entry and return without consuming the outer
    // decision or treating the inner verdict as this sender's result.
    if (pending->depth) {
        unsigned depth = udp_enter(pending->depth);
        if (!depth) bpf_map_delete_elem(&udp_attempts,&id);
        else pending->depth = depth;
        struct delivery_stats *stats = delivery_counts();
        if (stats) {
            __sync_fetch_and_add(&stats->udp_nested,1);
            if (!depth) __sync_fetch_and_add(&stats->udp_overflow,1);
        }
        return 0;
    }
    struct udp_attempt attempt = *pending;
    __u32 zero = 0;
    __u32 *ns = bpf_map_lookup_elem(&udp_namespace,&zero);
    const struct nf_hook_state *state = BPF_CORE_READ(pkt,state);
    if (!ns || !*ns || !state || BPF_CORE_READ(state,hook) != 3 ||
        BPF_CORE_READ(state,pf) != attempt.peer.family ||
        BPF_CORE_READ(state,net,ns.inum) != *ns || !owned_output(priv)) return 0;
    if (!same_attempt(&attempt)) return 0;
    struct delivery_stats *stats = delivery_counts();
    if (stats) __sync_fetch_and_add(&stats->udp_output,1);
    struct sock *sk = BPF_CORE_READ(state,sk);
    if (!sk || BPF_CORE_READ(sk,sk_protocol) != 17 ||
        BPF_CORE_READ(sk,__sk_common.skc_num) != attempt.source ||
        !original_udp(BPF_CORE_READ(pkt,skb),&attempt)) return 0;
    pending->depth = udp_enter(0);
    if (stats) __sync_fetch_and_add(&stats->udp_matched,1);
    return 0;
}

SEC("kretprobe/nft_do_chain")
int udp_verdict(struct pt_regs *ctx) {
    unsigned int result = (unsigned int)PT_REGS_RC(ctx);

    __u64 id = bpf_get_current_pid_tgid();
    struct udp_attempt *pending = bpf_map_lookup_elem(&udp_attempts,&id);
    if (!pending || !udp_outer_return(&pending->depth)) return 0;
    struct udp_attempt attempt = *pending;
    bpf_map_delete_elem(&udp_attempts,&id);
    struct delivery_stats *stats = delivery_counts();
    if (stats) __sync_fetch_and_add(&stats->udp_returned,1);
    if (!same_attempt(&attempt)) return 0;
    int reason = service_verdict(&attempt.peer,attempt.port,17,active_slot());
    // Older kernels return NF_DROP. NF_DROP_REASON consumes the skb
    // inside nft_do_chain and returns NF_STOLEN with EPERM encoded.
    // A bare NF_STOLEN (or an unrelated error) is not a denial.
    int dropped = result == 0 || result == (EPERM << 16 | 2);
    if ((reason == STRICT_DENY && dropped) || (reason == SHADOW && result == 1))
        network_event(&attempt.peer,attempt.port,2,SENDMSG,
                      reason == SHADOW ? UDP_PACKET_SHADOW : UDP_PACKET_DENIED);
    return 0;
}
