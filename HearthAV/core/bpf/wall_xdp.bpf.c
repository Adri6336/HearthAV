// SPDX-License-Identifier: GPL-2.0-only
// Ethernet ingress checks adapted from the HearthWall prototype. The
// production path never fabricates replies, trusts a learned neighbor,
// or rejects traffic solely because a flow was unseen. Kernel conntrack,
// transport reassembly and the existing nftables policy remain authoritative.
#include "include/wall.h"

struct hw_neighbor { __u32 ifindex, family; __u8 ip[16]; };
struct hw_link_addr { __u8 bytes[6]; __u16 pad; };
_Static_assert(sizeof(struct hw_neighbor) == 24 && sizeof(struct hw_link_addr) == 8,
               "HearthWall neighbor ABI");
struct hw_inventory {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __uint(map_flags,BPF_F_RDONLY_PROG);
    __type(key,struct hw_neighbor);
    __type(value,struct hw_link_addr);
} hw_empty SEC(".maps");
struct {
    __uint(type,BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries,1);
    __type(key,__u32);
    __array(values,struct hw_inventory);
} hw_neighbors SEC(".maps") = {.values={&hw_empty}};

enum hw_check { HW_PASS, HW_INVALID, HW_CONFLICT };

static __always_inline __u16 hw_short(const __u8 *b) {
    return ((__u16)b[0] << 8) | b[1];
}

static __always_inline const struct hw_link_addr *hw_pin(struct hw_neighbor *sender) {
    __u32 zero = 0;
    void *inventory = bpf_map_lookup_elem(&hw_neighbors,&zero);
    return inventory ? bpf_map_lookup_elem(inventory,sender) : 0;
}

static __always_inline int hw_diff(const struct hw_link_addr *expected, const __u8 *mac) {
    __u32 diff = 0;
#pragma unroll
    for (int i = 0; i < 6; i++) diff |= mac[i] ^ expected->bytes[i];
    return diff != 0;
}

static __always_inline int hw_arp(__u32 ifindex, const __u8 *eth, const __u8 *arp,
                                   const __u8 *end) {
    // IPv4-over-Ethernet ARP requests and replies, including announcements.
    if (arp+28 > end || hw_short(arp) != 1 || hw_short(arp+2) != 0x0800 ||
        arp[4] != 6 || arp[5] != 4 || (hw_short(arp+6) != 1 && hw_short(arp+6) != 2))
        return HW_PASS;
    struct hw_neighbor sender = {.ifindex=ifindex, .family=2};
    __builtin_memcpy(sender.ip,arp+14,4);
    const struct hw_link_addr *pin = hw_pin(&sender);
    if (pin && (hw_diff(pin,eth+6) || hw_diff(pin,arp+8))) return HW_CONFLICT;
    return HW_PASS;
}

static __always_inline int hw_zero16(const __u8 *addr) {
    __u32 nz = 0;
#pragma unroll
    for (int i = 0; i < 16; i++) nz |= addr[i];
    return !nz;
}

static __always_inline int hw_diff_mac(__u64 expected, const __u8 *mac) {
    __u32 diff = 0;
#pragma unroll
    for (int i = 0; i < 6; i++) diff |= mac[i] ^ ((expected >> (i * 8)) & 0xff);
    return diff != 0;
}

static __always_inline __u64 hw_pack_mac(const struct hw_link_addr *addr) {
    __u64 out = 0;
#pragma unroll
    for (int i = 0; i < 6; i++) out |= ((__u64)addr->bytes[i]) << (i * 8);
    return out;
}

// Global BPF subprogram so the verifier checks the 16-option NDP walk once
// instead of multiplying it by VLAN, IPv6 extension-header, and NDP-type states.
__noinline int hw_ndp_opts(struct xdp_md *ctx, __u64 opt_off, __u64 len,
                           __u32 check_kind, __u64 expected_mac) {
    if (opt_off > 16383 || len > 65535) return HW_INVALID;
    const __u8 *base = (void *)(long)ctx->data;
    const __u8 *end = (void *)(long)ctx->data_end;
    const __u8 *opt = base + (opt_off & 0x3fff);
#pragma clang loop unroll(disable)
    for (int i=0; i<16; i++) {
        if (len < 8 || opt+8 > end) break;
        if (!opt[1]) return HW_INVALID;
        if (check_kind && *opt == check_kind &&
            (opt[1] != 1 || hw_diff_mac(expected_mac, opt+2)))
            return HW_CONFLICT;
        __u64 step = (__u64)opt[1]*8;
        if (step > len || opt+step > end) return HW_INVALID;
        opt += step;
        len -= step;
    }
    if (len) return HW_INVALID;
    return HW_PASS;
}

__noinline int hw_ndp(struct xdp_md *ctx, __u64 ip_off, __u64 icmp_off, __u64 len) {
    if (ip_off > 32 || icmp_off > 16383 || len > 65535) return HW_PASS;
    const __u8 *eth = (void *)(long)ctx->data;
    const __u8 *end = (void *)(long)ctx->data_end;
    if (eth+14 > end) return HW_PASS;
    const __u8 *ip = eth + (ip_off & 0x3f);
    if (ip+40 > end) return HW_PASS;
    const __u8 *icmp = eth + (icmp_off & 0x3fff);
    if (len < 16 || icmp+16 > end) return HW_PASS;
    __u8 type = icmp[0];
    if (type != 134 && type != 135 && type != 136 && type != 137) return HW_PASS;
    if (ip[7] != 255 || icmp[1]) return HW_INVALID;
    __u32 ifindex = ctx->ingress_ifindex;
    struct hw_neighbor sender = {.ifindex=ifindex, .family=10};
    const struct hw_link_addr *pin_eth = 0;
    const struct hw_link_addr *pin_opt = 0;
    __u32 hdr;
    __u32 kind;
    if (type == 136) {
        if (len < 24 || icmp+24 > end) return HW_INVALID;
        __builtin_memcpy(sender.ip,icmp+8,16);   // NA target
        pin_eth = hw_pin(&sender);
        pin_opt = pin_eth;
        hdr = 24;
        kind = 2;
    } else if (type == 134) {
        if (ip[8] != 0xfe || (ip[9] & 0xc0) != 0x80) return HW_INVALID;
        __builtin_memcpy(sender.ip,ip+8,16);     // RA source
        pin_eth = hw_pin(&sender);
        pin_opt = pin_eth;
        hdr = 16;
        kind = 1;
    } else if (type == 135) {
        if (len < 24 || icmp+24 > end) return HW_INVALID;
        if (hw_zero16(ip+8)) return HW_PASS;     // DAD unspecified source
        __builtin_memcpy(sender.ip,ip+8,16);     // NS source
        pin_eth = hw_pin(&sender);
        pin_opt = pin_eth;
        hdr = 24;
        kind = 1;
    } else {
        // Redirect (137): link-local router source + optional Target Link-Layer Address.
        if (len < 40 || icmp+40 > end) return HW_INVALID;
        if (ip[8] != 0xfe || (ip[9] & 0xc0) != 0x80) return HW_INVALID;
        __builtin_memcpy(sender.ip,ip+8,16);     // Router source
        pin_eth = hw_pin(&sender);
        struct hw_neighbor target = {.ifindex=ifindex, .family=10};
        __builtin_memcpy(target.ip,icmp+8,16);   // Redirect target
        pin_opt = hw_pin(&target);
        hdr = 40;
        kind = 2;
    }
    // Keep map_value_or_null checks separate so Clang never folds them into
    // pointer bitwise-OR (rejected by the BPF verifier).
    barrier_var(pin_eth);
    barrier_var(pin_opt);
    int has_eth = 0;
    if (pin_eth) {
        has_eth = 1;
        if (hw_diff(pin_eth,eth+6)) return HW_CONFLICT;
    }
    __u32 check_kind = 0;
    __u64 expected_mac = 0;
    if (pin_opt) {
        check_kind = kind;
        expected_mac = hw_pack_mac(pin_opt);
    }
    if (!has_eth && !check_kind) return HW_PASS;
    return hw_ndp_opts(ctx, icmp_off + hdr, len - hdr, check_kind, expected_mac);
}

static __always_inline int hw_tcp_valid(const __u8 *tcp, const __u8 *end, __u32 len) {
    if (tcp+20 > end || len < 20) return 0;
    __u32 header = (tcp[12] >> 4)*4;
    __u8 flags = tcp[13];
    // Reject RFC 9293 unconditionally illegal TCP flag probes (SYN+FIN, SYN+RST,
    // FIN+RST, NULL scan flags==0, and XMAS scan FIN|PSH|URG == 0x29).
    if (header < 20 || header > len) return 0;
    if (!flags || ((flags & 2) && (flags & 5)) || ((flags & 5) == 5) || ((flags & 0x29) == 0x29))
        return 0;
    __u32 pos = 20;
#pragma clang loop unroll(disable)
    for (int i=0; i<5; i++) {
        if (pos >= header) break;
        const __u8 *p = tcp + pos;
        if (p+1 > end) return 0;
        if (!p[0]) break;
        if (p[0] == 1) { pos++; continue; }
        if (p+2 > end || p[1] < 2 || pos+p[1] > header) return 0;
        pos += p[1];
    }
    return 1;
}

static __always_inline int hw_mapped(const __u8 *addr) {
    __u32 nonzero = 0;
#pragma unroll
    for (int i=0; i<10; i++) nonzero |= addr[i];
    return !nonzero && addr[10] == 255 && addr[11] == 255;
}

static __always_inline int hw_inspect(struct xdp_md *ctx, __u32 revision) {
    const __u8 *eth = (void *)(long)ctx->data;
    const __u8 *end = (void *)(long)ctx->data_end;
    if (eth+14 > end) return HW_PASS;
    __u16 type = hw_short(eth+12);
    __u32 ip_off = 14;
    const __u8 *ip = eth+14;
#pragma unroll
    for (int v=0; v<2; v++) {
        if (type != 0x8100 && type != 0x88a8) break;
        if (ip+4 > end) return HW_PASS;
        type = hw_short(ip+2);
        ip += 4;
        ip_off += 4;
    }
    if (type == 0x0806) return hw_arp(ctx->ingress_ifindex,eth,ip,end);
    struct hw_tuple key = {};
    __u32 len;
    const __u8 *t;
    if (type == 0x0800) {
        if (ip+20 > end) return HW_PASS;
        __u32 ihl = (ip[0] & 15)*4;
        len = hw_short(ip+2);
        if ((ip[0] >> 4) != 4 || ihl < 20 || (len && ihl > len)) return HW_INVALID;
        __u16 frag = hw_short(ip+6) & 0x3fff;
        // Reject Ptacek & Newsham tiny first-fragment TCP header evasion (MF=1, off=0, len-ihl<20).
        if ((frag & 0x2000) && !(frag & 0x1fff) && ip[9] == 6 && len && (len - ihl) < 20)
            return HW_INVALID;
        if (!len || ip+len > end || frag) return HW_PASS;
        __builtin_memcpy(key.remote,ip+12,4);
        __builtin_memcpy(key.local,ip+16,4);
        key.family = 2;
        key.protocol = ip[9];
        len -= ihl;
        t = ip + ihl;
    } else if (type == 0x86dd) {
        if (ip+40 > end) return HW_PASS;
        if ((ip[0] >> 4) != 6 || hw_mapped(ip+8) || hw_mapped(ip+24)) return HW_INVALID;
        len = hw_short(ip+4);
        if (!len || ip+40+len > end) return HW_PASS;
        __builtin_memcpy(key.remote,ip+8,16);
        __builtin_memcpy(key.local,ip+24,16);
        key.family = 10;
        key.protocol = ip[6];
        __u32 t_off = ip_off + 40;
        t = ip+40;
#pragma clang loop unroll(disable)
        for (int i=0; i<6; i++) {
            if (key.protocol != 0 && key.protocol != 43 && key.protocol != 60) break;
            if (len < 8 || t+4 > end) return HW_INVALID;
            if (key.protocol == 43 && !t[2] && t[3]) return HW_INVALID; // RH0
            __u32 ext = ((__u32)t[1]+1)*8;
            if (ext > len) return HW_INVALID;
            key.protocol = t[0];
            len -= ext;
            t += ext;
            t_off += ext;
        }
        // More than 6 chained IPv6 extension headers remaining is evasive/invalid (V2-046).
        if (key.protocol == 0 || key.protocol == 43 || key.protocol == 60) return HW_INVALID;
        if (key.protocol == 58) return hw_ndp(ctx, ip_off, t_off, len);
    } else return HW_PASS;
    if (key.protocol != 6 && key.protocol != 17) return HW_PASS;
    if (t+8 > end || len < 8) return HW_INVALID;
    if (key.protocol == 6 && !hw_tcp_valid(t,end,len)) return HW_INVALID;
    if (key.protocol == 17 && (hw_short(t+4) < 8 || hw_short(t+4) > len)) return HW_INVALID;
    key.port = hw_short(t);
    key.local_port = hw_short(t+2);
    const struct hw_seen *seen = bpf_map_lookup_elem(&hw_outgoing,&key);
    if (seen && seen->revision == revision && recent(bpf_ktime_get_ns(),seen->ts,120))
        HW_COUNT(xdp_replies);
    return HW_PASS;
}

SEC("xdp")
int wall_xdp(struct xdp_md *ctx) {
    __u32 revision = hw_revision();
    if (!(revision & 3)) return XDP_PASS;
    HW_COUNT(xdp_observed);
    int check = hw_inspect(ctx,revision);
    if (check == HW_PASS) return XDP_PASS;
    HW_COUNT(xdp_anomalies);
    if (check == HW_CONFLICT) HW_COUNT(neighbor_conflicts);
    // XDP has no trustworthy user identity. Only managed Strict is
    // allowed to apply the host-wide packet hygiene checks.
    if ((revision & 3) != HW_STRICT) return XDP_PASS;
    HW_COUNT(xdp_dropped);
    return XDP_DROP;
}
