// SPDX-License-Identifier: GPL-2.0-only
// Fallback cannot cover file hooks or writes to all connected sockets.
enum socket_op { OP_CONNECT, OP_SEND, OP_BIND };
static __always_inline int cgroup_policy(struct bpf_sock_addr *a, __u32 family, enum socket_op op) {
    __u64 id = bpf_get_current_cgroup_id();
    if (bpf_map_lookup_elem(&quarantine_cgroup_map,&id)) return 0;
    __u32 *z = bpf_map_lookup_elem(&agent_cgroups,&id);
    if (op == OP_BIND) return !z;
    struct dns_key k = {.family=family,.zone=z ? *z : 0};
    if (family == 2) __builtin_memcpy(k.ip,&a->user_ip4,4);
    else __builtin_memcpy(k.ip,a->user_ip6,16);
    normalize(&k);
    __u16 port = bpf_ntohs(a->user_port);
    int unbound_udp = op == OP_SEND && a->protocol == 17 && (!a->sk || !a->sk->src_port);
    __u32 protocol = (op == OP_CONNECT || unbound_udp) ? a->protocol : 0;
    // Defer only a bound DHCP pair to the system socket owner check in nft.
    if (!k.zone && protocol == 17 && a->sk && dhcp_pair(k.family,a->sk->src_port,port))
        protocol = 0;
    int reason = verdict(&k,port,protocol);
    return !reason || reason == SHADOW;
}
#define HOOK(name, family, op) SEC("cgroup/" #name) \
    int cg_##name(struct bpf_sock_addr *a) { return cgroup_policy(a,family,op); }
HOOK(connect4,2,OP_CONNECT)
HOOK(connect6,10,OP_CONNECT)
HOOK(sendmsg4,2,OP_SEND)
HOOK(sendmsg6,10,OP_SEND)
HOOK(bind4,2,OP_BIND)
HOOK(bind6,10,OP_BIND)

// Only dedicated, explicitly bound cgroups can use redirection. An unrelated
// process or an inherited flag alone never enables access to the resolver.
static __always_inline int stub_dns(volatile struct bpf_sock_addr *addr, int restore, __u32 family) {
    __u64 id = bpf_get_current_cgroup_id();
    __u32 *zone = bpf_map_lookup_elem(&agent_cgroups,&id);
    if (!zone) return 1;
    __u32 *port = bpf_map_lookup_elem(&zone_stubs,zone);
    const __be32 local4 = bpf_htonl(0x7f000036); // 127.0.0.54
    const __be32 local6[4] = {[3] = bpf_htonl(1)}; // ::1
    if (restore) {
        if (!port || addr->user_port != bpf_htons(*port)) return 1;
        if (family == 2 ? addr->user_ip4 != local4 :
            (addr->user_ip6[0] || addr->user_ip6[1] || addr->user_ip6[2] || addr->user_ip6[3] != local6[3])) return 1;
        struct resolver *p = bpf_sk_storage_get(&dns_origins,addr->sk,0,0);
        if (p && p->zone == *zone && p->family == family) {
            if (family == 2) addr->user_ip4 = p->original[0];
            else {
                addr->user_ip6[0] = p->original[0];
                addr->user_ip6[1] = p->original[1];
                addr->user_ip6[2] = p->original[2];
                addr->user_ip6[3] = p->original[3];
            }
            addr->user_port = bpf_htons(53);
        }
        return 1;
    }
    if (addr->user_port != bpf_htons(53)) return 1;
    if (!port || !*port || (addr->protocol != 6 && addr->protocol != 17)) return 0;
    struct resolver record = {.zone=*zone,.family=family};
    if (family == 2) record.original[0]=addr->user_ip4;
    else {
        record.original[0] = addr->user_ip6[0];
        record.original[1] = addr->user_ip6[1];
        record.original[2] = addr->user_ip6[2];
        record.original[3] = addr->user_ip6[3];
    }
    struct resolver *p = bpf_sk_storage_get(&dns_origins,addr->sk,&record,
                                            BPF_LOCAL_STORAGE_GET_F_CREATE);
    // Never rewrite a pending response to a different resolver's address.
    if (!p || p->zone != *zone || p->family != family ||
        p->original[0] != record.original[0] || p->original[1] != record.original[1] ||
        p->original[2] != record.original[2] || p->original[3] != record.original[3]) return 0;
    if (family == 2) addr->user_ip4 = local4;
    else {
        addr->user_ip6[0] = local6[0];
        addr->user_ip6[1] = local6[1];
        addr->user_ip6[2] = local6[2];
        addr->user_ip6[3] = local6[3];
    }
    addr->user_port = bpf_htons(*port);
    return 1;
}
SEC("cgroup/connect4")
int dns_connect4(struct bpf_sock_addr *addr) { return stub_dns(addr,0,2); }
SEC("cgroup/sendmsg4")
int dns_sendmsg4(struct bpf_sock_addr *addr) { return stub_dns(addr,0,2); }
SEC("cgroup/recvmsg4")
int dns_recvmsg4(struct bpf_sock_addr *addr) { return stub_dns(addr,1,2); }
SEC("cgroup/getpeername4")
int dns_peer4(struct bpf_sock_addr *addr) { return stub_dns(addr,1,2); }
SEC("cgroup/connect6")
int dns_connect6(struct bpf_sock_addr *addr) { return stub_dns(addr,0,10); }
SEC("cgroup/sendmsg6")
int dns_sendmsg6(struct bpf_sock_addr *addr) { return stub_dns(addr,0,10); }
SEC("cgroup/recvmsg6")
int dns_recvmsg6(struct bpf_sock_addr *addr) { return stub_dns(addr,1,10); }
SEC("cgroup/getpeername6")
int dns_peer6(struct bpf_sock_addr *addr) { return stub_dns(addr,1,10); }
