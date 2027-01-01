// SPDX-License-Identifier: GPL-2.0-only
#include "include/app_permissions.h"
// Denials are synchronous. No userspace wait or authorization by process name.
static __always_inline __u32 active_slot(void) {
    __u32 zero = 0;
    __u32 *active = bpf_map_lookup_elem(&active_slot_idx,&zero);
    return active ? *active : 0;
}
static __always_inline int denied_prefix(struct dns_key *target, __u32 slot) {
    if (target->family == 2) {
        struct v4_key key = {.bits=32};
        __builtin_memcpy(key.ip,target->ip,4);
        void *trie = bpf_map_lookup_elem(&blocklist_v4_outer,&slot);
        return trie && bpf_map_lookup_elem(trie,&key);
    }
    struct v6_key key = {.bits=128};
    __builtin_memcpy(key.ip,target->ip,16);
    void *trie = bpf_map_lookup_elem(&blocklist_v6_outer,&slot);
    return trie && bpf_map_lookup_elem(trie,&key);
}

static __always_inline void normalize(struct dns_key *k) {
    // IPv4 mapped IPv6 must receive identical IPv4 policy.
    const __u8 *a = k->ip;
    if (k->family == 10 && !a[0] && !a[1] && !a[2] && !a[3] && !a[4] && !a[5] &&
        !a[6] && !a[7] && !a[8] && !a[9] && a[10]==255 && a[11]==255) {
        __builtin_memcpy(k->ip,k->ip+12,4);
        __builtin_memset(k->ip+4,0,12);
        k->family=2;
    }
}

static __always_inline int dhcp_destination(const struct dns_key *k, __u16 port) {
    if (k->family == 2 && port == 67) {
        __be32 v4;
        __builtin_memcpy(&v4, k->ip, 4);
        return v4 == 0xffffffffU;
    }
    if (k->family == 10 && port == 547) {
        __be32 v6[4];
        __builtin_memcpy(v6, k->ip, 16);
        return v6[0] == bpf_htonl(0xff020000U) && !v6[1] && !v6[2] &&
               v6[3] == bpf_htonl(0x00010002U);
    }
    return 0;
}

// A bound DHCP client may connect to the original server at renewal.
// The packet filter still checks socket ownership, explicit rules and feeds.
static __always_inline int dhcp_pair(__u32 family, __u16 source, __u16 dest) {
    return (family == 2 && source == 68 && dest == 67) ||
           (family == 10 && source == 546 && dest == 547);
}

// Exact port and any-port matches carry their original policy order.
// Never apply a new-flow default to data on an accepted server socket.
static __always_inline int service_verdict(struct dns_key *k, __u16 port,
                                           __u32 protocol, __u32 slot) {
    if (!protocol) return NORMAL;
    if (k->family == 2 ? !external_ipv4(k->ip) : !external_ipv6(k->ip)) return NORMAL;
    void *trie = bpf_map_lookup_elem(&outgoing_slots,&slot);
    if (!trie) return NORMAL;
    struct outgoing_key key = {.bits=32};
    __u32 *mode = bpf_map_lookup_elem(trie,&key);
    if (!mode) return NORMAL;
    __u32 selected = *mode;
    // Block external non-TCP/UDP protocols (ICMP, raw, SCTP, etc.) in Strict/Lockdown
    // (selected == 2 for Strict, 3 for Lockdown).
    if (protocol != 6 && protocol != 17)
        return selected >= 2 ? STRICT_DENY : NORMAL;
    if (!port) return selected == 1 ? SHADOW : STRICT_DENY;
    // Only defer DHCP broadcast / link-local multicast to packet rules so
    // arbitrary unicast UDP port 67/547 destinations cannot bypass Strict/Lockdown.
    if (protocol == 17 && dhcp_destination(k, port)) return NORMAL;
    int fallback = selected == 1 ? SHADOW : STRICT_DENY;
    key.bits = k->family == 2 ? 64 : 160;
    key.family = k->family;
    key.protocol = protocol;
    key.port = bpf_htons(port);
    __builtin_memcpy(key.ip,k->ip,16);
    __u32 *match = bpf_map_lookup_elem(trie,&key);
    __u32 rank = match ? *match : 0;
    key.port = 0;
    match = bpf_map_lookup_elem(trie,&key);
    if (match && (!rank || *match < rank)) rank = *match;
    // No overrides of explicit rules, zones, feed hits, or Lockdown.
    if (!rank && selected == 2 && protocol == 6 && !k->zone && app_retry(k,port)) return NORMAL;
    return (rank & 1) ? NORMAL : fallback;
}

static __always_inline int verdict(struct dns_key *k, __u16 port, __u32 protocol) {
    __u32 slot = active_slot();
    if (denied_prefix(k,slot)) return THREAT;
    if (k->zone) {
        if (!port || port == 853 || port == 53) return ZONE_DENY;
        __u64 *expiry = bpf_map_lookup_elem(&zone_dns_allow_map,k);
        if (!expiry || *expiry <= bpf_ktime_get_boot_ns()) return ZONE_DENY;
    }
    return service_verdict(k, port, protocol, slot);
}

static __noinline void network_event(struct dns_key *k,__u16 host,int type,__u32 kind,int reason){
    if (monitored()) {
        int category = socket_class(k->family == 10,k->ip,host,type == 1);
        if (!reason && (!category || (type != 1 && type != 2))) return;
        struct frame e = {};
        current(&e,kind);
        e.reason = reason;
        e.family = k->family;
        e.port = host;
        e.protocol = type == 1 ? 6 : 17;
        e.category = category;
        __builtin_memcpy(e.ip, k->ip, sizeof(e.ip));
        // Count a monitored decision even when the destination ring is
        // full. Keep firewall-only accounting off file and process hooks.
        struct delivery_stats *stats = 0;
        int preview = reason == SHADOW || reason == UDP_PACKET_SHADOW;
        if (preview || reason == STRICT_DENY || reason == UDP_PACKET_DENIED) {
            stats = delivery_counts();
            if (stats) {
                if (reason == STRICT_DENY) __sync_fetch_and_add(&stats->socket_denied,1);
                else if (reason == UDP_PACKET_DENIED) __sync_fetch_and_add(&stats->packet_denied,1);
                else if (reason == SHADOW) __sync_fetch_and_add(&stats->preview_socket,1);
                else __sync_fetch_and_add(&stats->preview_packet,1);
            }
        }
        if (emit(&e) && stats) {
            if (preview) __sync_fetch_and_add(&stats->preview_queued,1);
            else __sync_fetch_and_add(&stats->queued,1);
        }
    }
}

#include "include/udp_reporting.h"

static __noinline int zone_loopback_bind_allowed(struct socket *s, struct sock *sk,
                                                 void *name, int len, __u32 zone) {
    if (!(zone_policy_flags(zone) & ZONE_FLAG_ALLOW_LOOPBACK_BIND)) return 0;
    if (!((s->type == 1 && sk->sk_protocol == 6) ||
          (s->type == 2 && sk->sk_protocol == 17))) return 0;
    if (!name || len < 4) return 0;
    struct { __u16 family; __be16 port; } bh = {};
    if (bpf_probe_read_kernel(&bh, 4, name)) return 0;
    struct dns_key bk = {.family = bh.family};
    if (bk.family == 2) {
        if (len < 16 || bpf_probe_read_kernel(bk.ip, 4, name + 4)) return 0;
    } else if (bk.family == 10) {
        if (len < 24 || bpf_probe_read_kernel(bk.ip, 16, name + 8)) return 0;
    } else {
        return 0;
    }
    normalize(&bk);
    __u16 host = bpf_ntohs(bh.port);
    if (host == 53 || host == 853) return 0;
    if (host) {
        __u32 pk = host;
        if (bpf_map_lookup_elem(&stub_owners, &pk)) return 0;
    }
    if (bk.family == 2) {
        return bk.ip[0] == 127 && bk.ip[1] == 0 && bk.ip[2] == 0 && bk.ip[3] == 1;
    }
    __be32 v6[4];
    __builtin_memcpy(v6, bk.ip, 16);
    return !v6[0] && !v6[1] && !v6[2] && v6[3] == bpf_htonl(1);
}

static __always_inline int check_socket(struct socket *s, void *name, int len, __u32 kind, int size) {
    struct sock *sk = s->sk;
    if (!sk) return 0;
    struct dns_key k = {.family=sk->__sk_common.skc_family};
    __u64 id = bpf_get_current_cgroup_id();
    __u32 *z = 0;
    if (zones_are_active()) {
        z = bpf_map_lookup_elem(&agent_cgroups,&id);
        struct proc_lineage *p = actor();
        k.zone = z ? *z : p ? p->zone : 0;
    }
    int blocked = isolated();
    if (k.family != 2 && k.family != 10) {
        if (blocked) return refuse(kind, ISOLATION);
        if (k.zone && (k.family != 1 ||
            (kind == OPEN && !(zone_policy_flags(k.zone) & ZONE_FLAG_ALLOW_UNIX))))
            return refuse(kind, ZONE_DENY);
        if (is_covert_family((__u16)k.family) && (kind == CONNECT || kind == SENDMSG)) {
            if (monitored() && telemetry_allow(kind == CONNECT ? RATE_CONNECT : RATE_SEND, 64)) {
                __u8 zero_ip[16] = {};
                emit_network_frame(zero_ip, 0, kind, UDP, ((__u32)k.family << 8));
            }
            __u32 slot = active_slot();
            void *trie = bpf_map_lookup_elem(&outgoing_slots, &slot);
            struct outgoing_key mk = {.bits = 32};
            __u32 *mode = trie ? bpf_map_lookup_elem(trie, &mk) : 0;
            if (mode && *mode >= 2) return refuse(kind, STRICT_DENY);
        }
        return 0;
    }
    if (kind == OPEN) {
        if (blocked) return refuse(OPEN, ISOLATION);
        if (k.zone) {
            if (zone_loopback_bind_allowed(s, sk, name, len, k.zone)) return 0;
            return refuse(OPEN, ZONE_DENY);
        }
        return 0;
    }
    __be16 port = 0;
    // Ignore caller-supplied msg_name on established TCP sockets (skc_dport != 0);
    // only unconnected TCP (e.g., MSG_FASTOPEN) honors msg_name.
    if (kind == SENDMSG && (s->type & 15) == 1 && sk->__sk_common.skc_dport != 0) {
        name = NULL;
        len = 0;
    }
    if (name && len) {
        struct { __u16 family; __be16 port; } h = {};
        if (len < 4 || bpf_probe_read_kernel(&h,4,name)) goto invalid;
        if (!h.family && kind == CONNECT) return 0; // disconnect
        if (!h.family && kind == SENDMSG && sk->__sk_common.skc_family == 2) h.family = 2;
        k.family = h.family;
        port = h.port;
        if (k.family == 2) {
            if (len < 16 || bpf_probe_read_kernel(k.ip,4,name+4)) goto invalid;
        } else if (k.family == 10) {
            if (len < 24 || bpf_probe_read_kernel(k.ip,16,name+8)) goto invalid;
        } else goto invalid;
    } else {
        port = sk->__sk_common.skc_dport;
        if (k.family == 2) {
            __be32 ip = sk->__sk_common.skc_daddr;
            __builtin_memcpy(k.ip,&ip,4);
        } else if (bpf_probe_read_kernel(k.ip,16,&sk->__sk_common.skc_v6_daddr)) goto invalid;
    }
    normalize(&k);
    __u16 host = bpf_ntohs(port);
    // A bound UDP socket can be replying to an incoming client. Only
    // conntrack can distinguish that from a new destination on sendto.
    // TCP Fast Open (MSG_FASTOPEN) initiates an outbound SOCK_STREAM flow via
    // sendmsg(msg_name != NULL) without invoking socket_connect() (H10).
    // Non-TCP/UDP protocols (ICMP, raw, SCTP) and SOCK_RAW sockets always undergo
    // outbound checks and are never exempted by port == 0.
    int is_raw = s->type == 3;
    int outbound = kind == CONNECT || is_raw ||
                   (sk->sk_protocol != 6 && sk->sk_protocol != 17) ||
                   (name && len && s->type == 1) ||
                   (name && len && s->type == 2 && !sk->__sk_common.skc_num);
    int renewal = !k.zone && s->type == 2 && sk->sk_protocol == 17 &&
                  dhcp_pair(k.family,sk->__sk_common.skc_num,host) && sk->sk_uid.val < 1000;
    __u32 check_proto = outbound && !renewal ? (is_raw ? 255 : sk->sk_protocol) : 0;
    int reason = blocked ? ISOLATION : verdict(&k,host,check_proto);
    // Both families use the same per-zone port. Never grant an IPv6
    // socket with an IPv4-mapped peer the native IPv6 resolver exception.
    __be32 v6[4];
    __builtin_memcpy(v6,k.ip,16);
    int local = k.family == 2 ?
        (k.ip[0]==127 && k.ip[1]==0 && k.ip[2]==0 && k.ip[3]==54) :
        (!v6[0] && !v6[1] && !v6[2] && v6[3] == bpf_htonl(1));
    if (!blocked && local) {
        __u32 port_key = host;
        __u32 *owner = bpf_map_lookup_elem(&stub_owners,&port_key);
        if (owner && (!z || *z != *owner)) reason = ZONE_DENY;
    }
    if (!blocked && k.zone) {
        if (!((s->type == 1 && sk->sk_protocol == 6) ||
              (s->type == 2 && sk->sk_protocol == 17))) reason = ZONE_DENY;
        else if (z && k.family == sk->__sk_common.skc_family) {
            __u32 *stub = bpf_map_lookup_elem(&zone_stubs,&k.zone);
            // The matching cgroup hook rewrites the requested resolver.
            // A connected socket already exposes the private loopback peer.
            if (stub && *stub && ((host == 53 && name && len >= (k.family == 2 ? 16 : 24)) ||
                                  (local && host == *stub))) reason = NORMAL;
        }
    }
    __u32 zero = 0;
    __u64 *epoch = bpf_map_lookup_elem(&global_policy_epoch,&zero);
    // Last-observed policy only. Never reuse an allow across destinations,
    // socket transfers, updated TTLs or concurrent unconnected datagrams.
    struct sk_policy_cache *cache = bpf_sk_storage_get(&sk_verdict_storage,sk,0,
                                                       BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (cache && epoch) {
        cache->epoch = *epoch;
        cache->cgroup = id;
        cache->zone = k.zone;
        cache->reason = reason;
        if (!reason && size > 0) __sync_fetch_and_add(&cache->bytes_out,(__u64)size);
    }
    if (kind == SENDMSG && !reason && !outbound && !renewal && name && len &&
        s->type == 2 && sk->sk_protocol == 17 && epoch)
        remember_udp(&k,host,sk->__sk_common.skc_num,*epoch);
    int emit_event = 1;
    if (kind == CONNECT && !reason) {
        if (!telemetry_allow(RATE_CONNECT, 64)) emit_event = 0;
    } else if (kind == SENDMSG && !reason && cache) {
        __u64 now = bpf_ktime_get_ns();
        __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
        __u32 cred_epoch = current_cred_epoch();
        int cred_advanced = cache->last_cred_epoch != cred_epoch || cache->last_tgid != tgid;
        __u32 diff = (cache->last_family ^ k.family) | (cache->last_port ^ host) |
                     (cache->last_tgid ^ tgid) | (cache->last_cred_epoch ^ cred_epoch);
#pragma unroll
        for (int i = 0; i < 16; i++) diff |= cache->last_peer[i] ^ k.ip[i];
        if (!diff && cache->last_send_ts && now >= cache->last_send_ts &&
            now - cache->last_send_ts < 1000000000ULL) {
            emit_event = 0;
        } else if (!cred_advanced && !telemetry_allow(RATE_SEND, 64)) {
            emit_event = 0;
        } else {
            cache->last_send_ts = now;
            cache->last_family = k.family;
            cache->last_port = host;
            cache->last_tgid = tgid;
            cache->last_cred_epoch = cred_epoch;
            __builtin_memcpy(cache->last_peer, k.ip, 16);
        }
    }
    if (emit_event) network_event(&k,host,s->type,kind,reason);
    if (!reason || reason == SHADOW) return 0;
    // Keep the errno constant on the denial branch. Clang otherwise emits
    // a negated boolean whose range Linux 6.12 loses at the LSM return.
    int denied = -EPERM;
    barrier_var(denied);
    return denied;
invalid:
    return blocked || k.zone ? refuse(kind,blocked ? ISOLATION : ZONE_DENY) : 0;
}

SEC("lsm/socket_connect")
int BPF_PROG(check_connect, struct socket *s, void *name, int len, int ret) {
    (void)ctx;
    if (ret) return ret;
    observe(OBSERVED_SOCK);
    if (unix_zone(s)) return refuse(CONNECT, isolated() ? ISOLATION : ZONE_DENY);
    return check_socket(s,name,len,CONNECT,0);
}

SEC("lsm/socket_sendmsg")
int BPF_PROG(check_send, struct socket *s, struct msghdr *msg, int size, int ret) {
    (void)ctx;
    forget_udp();
    if (ret) return ret;
    if (unix_zone(s)) {
        if (isolated()) return refuse(SENDMSG, ISOLATION);
        // PID 1's root launcher must return the selected UID over its
        // inherited socketpair before it can drop credentials and exec.
        // Never exempt a job UID, new connection or named destination.
        struct task_struct *task = bpf_get_current_task_btf();
        if (!msg->msg_name && !msg->msg_namelen && !(__u32)bpf_get_current_uid_gid() &&
            task->real_parent->tgid == 1) return 0;
        return refuse(SENDMSG,ZONE_DENY);
    }
    return check_socket(s,msg->msg_name,msg->msg_namelen,SENDMSG,size);
}

SEC("lsm/socket_bind")
int BPF_PROG(check_bind, struct socket *s, void *name, int len, int ret) {
    (void)ctx;
    return ret ? ret : check_socket(s,name,len,OPEN,0);
}
