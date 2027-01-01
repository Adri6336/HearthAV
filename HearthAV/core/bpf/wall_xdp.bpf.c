// SPDX-License-Identifier: GPL-2.0-only
// Ethernet ingress checks adapted from the HearthWall prototype and hardened
// under HearthWall v2 (RC-13, RC-20): RFC 6980 fragmented-NDP rejection, IPv6
// fragment-header inner inspection, RFC 1858 FO==1 & MF=1 first-fragment TCP
// validation, full 40-byte TCP option walk, stacked-VLAN >2 & IPv6 zero-len
// jumbogram rejection, Autonomous+Strict pinned-neighbor conflict dropping,
// unsolicited XDP telemetry (`hw_xdp_events`), line-rate quarantine
// (`hw_quarantine`), real listening-port awareness (`hw_open_ports`), and
// budget-capped stateless SipHash-2-4 XDP_TX Mirage (`hw_mirage_cfg` /
// `hw_mirage_peers`). Never trusts an unpinned neighbor or drops traffic solely
// because an outbound tuple was unseen.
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

RING(hw_xdp_events,1);
MAP(hw_quarantine,LRU_HASH,struct hw_addr,struct hw_ban,HW_XDP_QUARANTINE_MAX,0);
MAP(hw_open_ports,HASH,struct hw_port_key,__u8,HW_XDP_OPEN_PORTS_MAX,0);
MAP(hw_mirage_cfg,ARRAY,__u32,struct hw_mirage_cfg,1,0);
MAP(hw_mirage_peers,LRU_HASH,struct hw_addr,struct hw_mirage_peer,HW_XDP_MIRAGE_PEERS_MAX,0);

enum hw_check { HW_PASS, HW_INVALID, HW_CONFLICT, HW_QUARANTINED, HW_MIRAGE_SENT, HW_MIRAGE_DROP };

struct hw_xdp_meta {
    __u8 remote[16];
    __u8 local[16];
    __u32 tcp_seq;
    __u32 tcp_ack;
    __u32 payload_len;
    __u32 pay_off;
    __u32 peer_tsval;
    __u16 src_port;
    __u16 dst_port;
    __u16 wire_len;
    __u16 xdp_flags;
    __u8 protocol;
    __u8 family;
    __u8 tcp_flags;
    __u8 ipv6_ext_headers;
    __u8 has_peer_ts;
    __u8 pad[3];
};

static __always_inline __u16 hw_short(const __u8 *b) {
    return ((__u16)b[0] << 8) | b[1];
}

static __always_inline __u32 hw_word(const __u8 *b) {
    return ((__u32)b[0] << 24) | ((__u32)b[1] << 16) | ((__u32)b[2] << 8) | b[3];
}

static __always_inline void hw_put_short(__u8 *b, __u16 v) {
    b[0] = (__u8)(v >> 8);
    b[1] = (__u8)(v & 0xff);
}

static __always_inline void hw_put_word(__u8 *b, __u32 v) {
    b[0] = (__u8)(v >> 24);
    b[1] = (__u8)((v >> 16) & 0xff);
    b[2] = (__u8)((v >> 8) & 0xff);
    b[3] = (__u8)(v & 0xff);
}

static __always_inline __u64 hw_rotl64(__u64 x, unsigned int r) {
    return (x << r) | (x >> (64 - r));
}

#define HW_SIPROUND(v0, v1, v2, v3) do { \
    (v0) += (v1); (v1) = hw_rotl64((v1), 13); (v1) ^= (v0); (v0) = hw_rotl64((v0), 32); \
    (v2) += (v3); (v3) = hw_rotl64((v3), 16); (v3) ^= (v2); \
    (v0) += (v3); (v3) = hw_rotl64((v3), 21); (v3) ^= (v0); \
    (v2) += (v1); (v1) = hw_rotl64((v1), 17); (v1) ^= (v2); (v2) = hw_rotl64((v2), 32); \
} while (0)

static __always_inline __u64 hw_le64(const __u8 *p) {
    return ((__u64)p[0])       | ((__u64)p[1] << 8)  | ((__u64)p[2] << 16) | ((__u64)p[3] << 24) |
           ((__u64)p[4] << 32) | ((__u64)p[5] << 40) | ((__u64)p[6] << 48) | ((__u64)p[7] << 56);
}

// Exact SipHash-2-4 stateless SYN-cookie ISN matching hearth_wall::inbound::mirage::compute_isn
// byte-for-byte (47-byte canonical input + full 64-bit epoch MAC, RC-10).
static __noinline __u32 hw_mirage_isn(const struct hw_mirage_cfg *cfg,
                                      const struct hw_xdp_meta *m,
                                      __u64 full_epoch, __u8 persona_id) {
    __u8 buf[47] = {};
    if (m->family == 2) {
        buf[0] = 4;
        buf[1] = m->remote[0]; buf[2] = m->remote[1]; buf[3] = m->remote[2]; buf[4] = m->remote[3];
        buf[17] = 4;
        buf[18] = m->local[0]; buf[19] = m->local[1]; buf[20] = m->local[2]; buf[21] = m->local[3];
    } else {
        buf[0] = 6;
        __builtin_memcpy(buf + 1, m->remote, 16);
        buf[17] = 6;
        __builtin_memcpy(buf + 18, m->local, 16);
    }
    buf[34] = (__u8)(m->src_port & 0xff);
    buf[35] = (__u8)(m->src_port >> 8);
    buf[36] = (__u8)(m->dst_port & 0xff);
    buf[37] = (__u8)(m->dst_port >> 8);
    __u64 ep = full_epoch;
#pragma unroll
    for (int i = 0; i < 8; i++) buf[38 + i] = (__u8)((ep >> (i * 8)) & 0xff);
    buf[46] = persona_id & 0x07;

    __u64 v0 = 0x736f6d6570736575ULL ^ cfg->key0;
    __u64 v1 = 0x646f72616e646f6dULL ^ cfg->key1;
    __u64 v2 = 0x6c7967656e657261ULL ^ cfg->key0;
    __u64 v3 = 0x7465646279746573ULL ^ cfg->key1;

#pragma unroll
    for (int blk = 0; blk < 5; blk++) {
        __u64 w = hw_le64(buf + blk * 8);
        v3 ^= w;
        HW_SIPROUND(v0, v1, v2, v3);
        HW_SIPROUND(v0, v1, v2, v3);
        v0 ^= w;
    }
    __u64 b = (47ULL << 56) |
              ((__u64)buf[40])       | ((__u64)buf[41] << 8)  | ((__u64)buf[42] << 16) |
              ((__u64)buf[43] << 24) | ((__u64)buf[44] << 32) | ((__u64)buf[45] << 40) |
              ((__u64)buf[46] << 48);
    v3 ^= b;
    HW_SIPROUND(v0, v1, v2, v3);
    HW_SIPROUND(v0, v1, v2, v3);
    v0 ^= b;

    v2 ^= 0xff;
    HW_SIPROUND(v0, v1, v2, v3);
    HW_SIPROUND(v0, v1, v2, v3);
    HW_SIPROUND(v0, v1, v2, v3);
    HW_SIPROUND(v0, v1, v2, v3);

    __u32 mac24 = ((__u32)(v0 ^ v1 ^ v2 ^ v3)) & 0x00ffffffU;
    __u32 ep_low5 = (__u32)(full_epoch & 0x1fULL);
    return (ep_low5 << 27) | (((__u32)(persona_id & 0x07)) << 24) | mac24;
}

static __always_inline int hw_mirage_verify_ack(const struct hw_mirage_cfg *cfg,
                                                const struct hw_xdp_meta *m, __u64 ts_ns) {
    if (!m->tcp_ack) return 0;
    __u32 seq_cand = m->tcp_ack - 1U;
    __u32 epoch_low5 = (seq_cand >> 27) & 0x1fU;
    __u8 persona_id = (__u8)((seq_cand >> 24) & 0x07U);
    if (persona_id >= 6) return 0;
    __u64 cur_full = ts_ns / 60000000000ULL;
    __u64 cand_full;
    if ((__u32)(cur_full & 0x1fULL) == epoch_low5) {
        cand_full = cur_full;
    } else if (cur_full > 0 && (__u32)((cur_full - 1ULL) & 0x1fULL) == epoch_low5) {
        cand_full = cur_full - 1ULL;
    } else {
        return 0;
    }
    __u32 expected = hw_mirage_isn(cfg, m, cand_full, persona_id);
    __u32 diff = seq_cand ^ expected;
    __u32 collapsed = diff | (0U - diff);
    return (collapsed >> 31) == 0;
}

static __noinline void hw_xdp_emit(struct xdp_md *ctx, const struct hw_xdp_meta *m,
                                   int capture_payload) {
    struct hw_xdp_event *ev = bpf_ringbuf_reserve(&hw_xdp_events, sizeof(*ev), 0);
    if (!ev) return;
    ev->ts = bpf_ktime_get_ns();
    __builtin_memcpy(ev->remote, m->remote, 16);
    __builtin_memcpy(ev->local, m->local, 16);
    ev->ifindex = ctx->ingress_ifindex;
    ev->tcp_seq = m->tcp_seq;
    ev->tcp_ack = m->tcp_ack;
    ev->payload_len = m->payload_len;
    ev->src_port = m->src_port;
    ev->dst_port = m->dst_port;
    ev->wire_len = m->wire_len;
    ev->xdp_flags = m->xdp_flags;
    ev->version = 1;
    ev->protocol = m->protocol;
    ev->family = m->family;
    ev->tcp_flags = m->tcp_flags;
    ev->ipv6_ext_headers = m->ipv6_ext_headers;
    __builtin_memset(ev->payload, 0, HW_XDP_CAPTURE);
    __u16 cap = 0;
    if (capture_payload && m->payload_len > 0) {
        const __u8 *base = (void *)(long)ctx->data;
        const __u8 *end = (void *)(long)ctx->data_end;
        __u32 off = m->pay_off & 0x3fffU;
        __u32 plen = m->payload_len > HW_XDP_CAPTURE ? HW_XDP_CAPTURE : m->payload_len;
        if (bpf_core_enum_value_exists(enum bpf_func_id___hearth, BPF_FUNC_xdp_load_bytes___hearth)) {
            __u64 pkt_len = (end > base) ? (__u64)((long)end - (long)base) : 0;
            if (pkt_len > off) {
                __u64 avail = pkt_len - off;
                __u64 n = avail < (__u64)plen ? avail : (__u64)plen;
                // Use 64-bit `n` with separate bounds checks so Clang compares `n`
                // directly without 32-bit copy/shift or `(n - 1) <= 127` folding,
                // proving `1 <= r4 <= 128` for bpf_xdp_load_bytes (ARG_CONST_SIZE).
                if (n >= 1ULL) {
                    barrier_var(n);
                    if (n <= HW_XDP_CAPTURE &&
                        bpf_xdp_load_bytes(ctx, off, ev->payload, (__u32)n) == 0) {
                        cap = (__u16)n;
                    }
                }
            }
        } else {
            // Pre-5.18 bounded fallback (8-byte chunks only, O(16) verifier states).
#pragma clang loop unroll(disable)
            for (__u32 i = 0; i < HW_XDP_CAPTURE / 8U; i++) {
                __u32 pos = i * 8U;
                if (pos + 8U > plen) break;
                const __u8 *p = base + off + pos;
                if (p + 8 > end) break;
                __builtin_memcpy(&ev->payload[pos], p, 8);
                cap = (__u16)(pos + 8U);
            }
        }
    }
    ev->captured = cap;
    bpf_ringbuf_submit(ev, 0);
}

static __always_inline __u16 hw_csum_fold(__u32 sum) {
    sum = (sum & 0xffffU) + (sum >> 16);
    sum = (sum & 0xffffU) + (sum >> 16);
    return (__u16)(~sum);
}

struct hw_rewrite_args {
    __u32 reply_seq;
    __u32 reply_ack;
    __u32 peer_tsval;
    __u32 ts_now;
    __u16 reply_win;
    __u16 ip_id;
    __u8 family;
    __u8 ttl;
    __u8 reply_flags;
    __u8 persona_id;
    __u8 has_peer_ts;
    __u8 pad[3];
};

static __always_inline __u16 hw_persona_mss(__u8 persona_id) {
    if (persona_id == 4) return 1380U;
    if (persona_id == 5) return 1440U;
    return 1460U;
}

static __always_inline __u8 hw_persona_wscale(__u8 persona_id) {
    switch (persona_id) {
    case 0: return 6;
    case 1: return 7;
    case 2: return 3;
    case 3: return 8;
    case 4: return 0;
    case 5: return 5;
    default: return 6;
    }
}

static __always_inline __u16 hw_mirage_zwp_window(__u32 prev_zwp_sent, __u16 init_win) {
    if (prev_zwp_sent == 0) {
        if (init_win < 64U) return init_win >> 1;
        __u16 s0 = init_win >> 4;
        if (s0 < 64U) s0 = 64U;
        return s0 > init_win ? init_win : s0;
    }
    if (prev_zwp_sent == 1) {
        if (init_win < 64U) return init_win >> 2;
        return 16U;
    }
    return 0U;
}

static __always_inline int hw_mirage_write_tcp(__u8 *tcp, const __u8 *end, __u32 opt_len,
                                               const struct hw_rewrite_args *a,
                                               __u32 pseudo_sum) {
    if (tcp + 20 > end) return 0;
    __u16 orig_sp = hw_short(tcp);
    __u16 orig_dp = hw_short(tcp + 2);
    hw_put_short(tcp, orig_dp);
    hw_put_short(tcp + 2, orig_sp);
    hw_put_word(tcp + 4, a->reply_seq);
    hw_put_word(tcp + 8, a->reply_ack);
    tcp[12] = (__u8)(((20U + opt_len) / 4U) << 4);
    tcp[13] = a->reply_flags;
    hw_put_short(tcp + 14, a->reply_win);
    tcp[16] = 0; tcp[17] = 0; tcp[18] = 0; tcp[19] = 0;

    __u32 tsum = pseudo_sum + 6U + 20U + opt_len;
#pragma unroll
    for (int i = 0; i < 20; i += 2) tsum += ((__u32)tcp[i] << 8) | tcp[i + 1];

    if (opt_len == 20U) {
        if (tcp + 40 > end) return 0;
        __u8 *opt = tcp + 20;
        __u16 mss = hw_persona_mss(a->persona_id);
        __u8 ws = hw_persona_wscale(a->persona_id);
        opt[0] = 2; opt[1] = 4; hw_put_short(opt + 2, mss);
        opt[4] = 4; opt[5] = 2;
        opt[6] = 8; opt[7] = 10;
        hw_put_word(opt + 8, a->ts_now);
        hw_put_word(opt + 12, a->peer_tsval);
        opt[16] = 1;
        opt[17] = 3; opt[18] = 3; opt[19] = ws;
#pragma unroll
        for (int i = 0; i < 20; i += 2) tsum += ((__u32)opt[i] << 8) | opt[i + 1];
    } else if (opt_len == 12U) {
        if (tcp + 32 > end) return 0;
        __u8 *opt = tcp + 20;
        __u16 mss = hw_persona_mss(a->persona_id);
        __u8 ws = hw_persona_wscale(a->persona_id);
        opt[0] = 2; opt[1] = 4; hw_put_short(opt + 2, mss);
        opt[4] = 1;
        opt[5] = 3; opt[6] = 3; opt[7] = ws;
        opt[8] = 1; opt[9] = 1;
        opt[10] = 4; opt[11] = 2;
#pragma unroll
        for (int i = 0; i < 12; i += 2) tsum += ((__u32)opt[i] << 8) | opt[i + 1];
    } else if (opt_len == 4U) {
        if (tcp + 24 > end) return 0;
        __u8 *opt = tcp + 20;
        __u16 mss = hw_persona_mss(a->persona_id);
        opt[0] = 2; opt[1] = 4; hw_put_short(opt + 2, mss);
        tsum += ((__u32)opt[0] << 8) | opt[1];
        tsum += ((__u32)opt[2] << 8) | opt[3];
    }
    hw_put_short(tcp + 16, hw_csum_fold(tsum));
    return 1;
}

// Rewrite an untagged IPv4 or IPv6 TCP ingress frame in-place into a strictly
// anti-amplifying (reply_len <= req_len) stateless Mirage SYN-ACK (with persona-coherent
// TCP options & non-zero IP ID) or smooth-decay ZWP ACK.
static __noinline int hw_mirage_rewrite(struct xdp_md *ctx, const struct hw_rewrite_args *a) {
    __u32 base = (a->family == 2) ? 54U : 74U;
    __u64 cur_len = (__u64)((long)ctx->data_end - (long)ctx->data);
    if (cur_len < base || cur_len > 65535U) return 0;
    __u32 opt_len = 0U;
    if (a->reply_flags == 0x12) {
        int allow_ts = (a->persona_id != 3) && (a->has_peer_ts != 0 || a->peer_tsval != 0U);
        __u32 desired = allow_ts ? 20U : 12U;
        if (cur_len >= base + desired) {
            opt_len = desired;
        } else if (cur_len >= base + 12U) {
            opt_len = 12U;
        } else if (cur_len >= base + 4U) {
            opt_len = 4U;
        }
    }
    __u32 target = base + opt_len;
    if (cur_len > target) {
        if (bpf_xdp_adjust_tail(ctx, (int)target - (int)cur_len) < 0) return 0;
    }
    __u8 *eth = (void *)(long)ctx->data;
    __u8 *end = (void *)(long)ctx->data_end;
    if (a->family == 2) {
        if (eth + 54 > end) return 0;
        __u8 mac[6];
        __builtin_memcpy(mac, eth, 6);
        __builtin_memcpy(eth, eth + 6, 6);
        __builtin_memcpy(eth + 6, mac, 6);

        __u8 *ip = eth + 14;
        __u8 src4[4];
        __builtin_memcpy(src4, ip + 12, 4);
        __builtin_memcpy(ip + 12, ip + 16, 4);
        __builtin_memcpy(ip + 16, src4, 4);
        ip[0] = 0x45;
        ip[1] = 0;
        hw_put_short(ip + 2, (__u16)(40U + opt_len));
        hw_put_short(ip + 4, a->ip_id ? a->ip_id : 1U);
        ip[6] = 0x40; ip[7] = 0;
        ip[8] = a->ttl;
        ip[9] = 6;
        ip[10] = 0; ip[11] = 0;
        __u32 isum = 0;
#pragma unroll
        for (int i = 0; i < 20; i += 2) isum += ((__u32)ip[i] << 8) | ip[i + 1];
        hw_put_short(ip + 10, hw_csum_fold(isum));

        __u32 psum = 0;
#pragma unroll
        for (int i = 12; i < 20; i += 2) psum += ((__u32)ip[i] << 8) | ip[i + 1];
        return hw_mirage_write_tcp(ip + 20, end, opt_len, a, psum);
    }
    if (eth + 74 > end) return 0;
    __u8 mac[6];
    __builtin_memcpy(mac, eth, 6);
    __builtin_memcpy(eth, eth + 6, 6);
    __builtin_memcpy(eth + 6, mac, 6);

    __u8 *ip6 = eth + 14;
    __u8 src6[16];
    __builtin_memcpy(src6, ip6 + 8, 16);
    __builtin_memcpy(ip6 + 8, ip6 + 24, 16);
    __builtin_memcpy(ip6 + 24, src6, 16);
    ip6[0] = 0x60; ip6[1] = 0; ip6[2] = 0; ip6[3] = 0;
    hw_put_short(ip6 + 4, (__u16)(20U + opt_len));
    ip6[6] = 6;
    ip6[7] = a->ttl;

    __u32 psum = 0;
#pragma unroll
    for (int i = 8; i < 40; i += 2) psum += ((__u32)ip6[i] << 8) | ip6[i + 1];
    return hw_mirage_write_tcp(ip6 + 40, end, opt_len, a, psum);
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

static __always_inline int hw_arp(struct xdp_md *ctx, __u32 ifindex, const __u8 *eth,
                                  const __u8 *arp, const __u8 *end) {
    // IPv4-over-Ethernet ARP requests and replies, including announcements.
    if (arp+28 > end || hw_short(arp) != 1 || hw_short(arp+2) != 0x0800 ||
        arp[4] != 6 || arp[5] != 4 || (hw_short(arp+6) != 1 && hw_short(arp+6) != 2))
        return HW_PASS;
    struct hw_neighbor sender = {.ifindex=ifindex, .family=2};
    __builtin_memcpy(sender.ip,arp+14,4);
    const struct hw_link_addr *pin = hw_pin(&sender);
    if (pin && (hw_diff(pin,eth+6) || hw_diff(pin,arp+8))) {
        struct hw_xdp_meta m = {.family=2, .protocol=0, .xdp_flags=HW_XDP_CONFLICT};
        __builtin_memcpy(m.remote, arp+14, 4);
        __builtin_memcpy(m.local, arp+24, 4);
        hw_xdp_emit(ctx, &m, 0);
        return HW_CONFLICT;
    }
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
    if (len) return check_kind ? HW_CONFLICT : HW_INVALID;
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

struct hw_tcp_opt_ctx {
    __u8 opts[40];
    __u32 opt_end;
    __u32 pos;
    __u32 peer_tsval;
    __u8 has_peer_ts;
    __u8 invalid;
    __u16 pad;
};

static long hw_tcp_opt_step(__u32 idx, void *arg) {
    (void)idx;
    struct hw_tcp_opt_ctx *st = arg;
    __u32 pos = st->pos;
    if (pos >= 40U || pos >= st->opt_end) return 1;
    __u8 kind = st->opts[pos];
    if (!kind) return 1;
    if (kind == 1) {
        st->pos = pos + 1U;
        return 0;
    }
    if (pos + 1U >= 40U || pos + 1U >= st->opt_end) {
        st->invalid = 1;
        return 1;
    }
    __u32 opt_len = st->opts[pos + 1U];
    if (opt_len < 2U || opt_len > 40U || pos + opt_len > st->opt_end) {
        st->invalid = 1;
        return 1;
    }
    if (kind == 8 && opt_len == 10U && pos <= 30U) {
        st->peer_tsval = hw_word(&st->opts[pos + 2U]);
        st->has_peer_ts = 1;
    }
    st->pos = pos + opt_len;
    return 0;
}

// Walk the complete bounded 40-byte TCP option area in a dedicated subprogram
// using bpf_loop (Linux 5.17+) so verifier complexity stays O(1) instead of
// multiplying across IPv4/IPv6/VLAN/extension-header paths (RC-13).
// Returns the validated TCP header length (20..=60), or 0 if invalid.
static __noinline __u32 hw_tcp_valid(struct xdp_md *ctx, __u32 tcp_off, __u32 len,
                                     struct hw_xdp_meta *meta) {
    const __u8 *data = (void *)(long)ctx->data;
    const __u8 *end = (void *)(long)ctx->data_end;
    if (tcp_off > 16383U) return 0;
    tcp_off &= 0x3fffU;
    const __u8 *tcp = data + tcp_off;
    if (tcp + 20 > end || len < 20) return 0;
    __u32 header = ((__u32)(tcp[12] >> 4)) * 4U;
    __u8 flags = tcp[13];
    // Reject RFC 9293 unconditionally illegal TCP flag probes (SYN+FIN, SYN+RST,
    // FIN+RST, NULL scan flags==0, and XMAS scan FIN|PSH|URG == 0x29).
    if (header < 20 || header > 60 || header > len) {
        meta->src_port = hw_short(tcp);
        meta->dst_port = hw_short(tcp + 2);
        meta->tcp_flags = flags;
        return 0;
    }
    if (!flags || ((flags & 2) && (flags & 5)) || ((flags & 5) == 5) || ((flags & 0x29) == 0x29)) {
        meta->src_port = hw_short(tcp);
        meta->dst_port = hw_short(tcp + 2);
        meta->tcp_flags = flags;
        return 0;
    }
    __u32 opt_end = header - 20U;
    if (opt_end > 40U) return 0;
    if (opt_end > 0U) {
        struct hw_tcp_opt_ctx st = {.opt_end = opt_end};
        if (tcp + 20 + opt_end > end) {
            meta->src_port = hw_short(tcp);
            meta->dst_port = hw_short(tcp + 2);
            meta->tcp_flags = flags;
            meta->xdp_flags = HW_XDP_TCP_OPT_ANOM;
            return 0;
        }
#pragma clang loop unroll(disable)
        for (__u32 i = 0; i < 40U; i++) {
            if (i >= opt_end) break;
            const __u8 *b = tcp + 20 + i;
            if (b + 1 > end) {
                meta->src_port = hw_short(tcp);
                meta->dst_port = hw_short(tcp + 2);
                meta->tcp_flags = flags;
                meta->xdp_flags = HW_XDP_TCP_OPT_ANOM;
                return 0;
            }
            st.opts[i] = *b;
        }
        if (bpf_core_enum_value_exists(enum bpf_func_id___hearth, BPF_FUNC_loop___hearth)) {
            bpf_loop(40, hw_tcp_opt_step, &st, 0);
        } else {
#pragma clang loop unroll(disable)
            for (__u32 i = 0; i < 16U; i++) {
                if (hw_tcp_opt_step(i, &st)) break;
            }
        }
        if (st.invalid) {
            meta->src_port = hw_short(tcp);
            meta->dst_port = hw_short(tcp + 2);
            meta->tcp_flags = flags;
            meta->xdp_flags = HW_XDP_TCP_OPT_ANOM;
            return 0;
        }
        if (st.has_peer_ts) {
            meta->peer_tsval = st.peer_tsval;
            meta->has_peer_ts = 1;
        }
    }
    meta->tcp_seq = hw_word(tcp + 4);
    meta->tcp_ack = hw_word(tcp + 8);
    meta->tcp_flags = flags;
    return header;
}

static __always_inline int hw_mapped(const __u8 *addr) {
    __u32 nonzero = 0;
#pragma unroll
    for (int i=0; i<10; i++) nonzero |= addr[i];
    return !nonzero && addr[10] == 255 && addr[11] == 255;
}

static __always_inline int hw_is_loopback(__u8 family, const __u8 *ip) {
    if (family == 2) return ip[0] == 127;
    __u32 nz = 0;
#pragma unroll
    for (int i = 0; i < 15; i++) nz |= ip[i];
    return !nz && ip[15] == 1;
}

static __always_inline int hw_quarantined(__u32 mode, __u32 revision,
                                          __u8 family, const __u8 remote[16]) {
    if (mode < HW_AUTONOMOUS || hw_is_loopback(family, remote)) return 0;
    struct hw_addr qkey = {.family = family};
    __builtin_memcpy(qkey.ip, remote, 16);
    const struct hw_ban *ban = bpf_map_lookup_elem(&hw_quarantine, &qkey);
    return ban && ban->revision == revision && ban->expires_boot > bpf_ktime_get_boot_ns();
}

static __always_inline int hw_inspect(struct xdp_md *ctx, __u32 revision) {
    const __u8 *eth = (void *)(long)ctx->data;
    const __u8 *end = (void *)(long)ctx->data_end;
    if (eth+14 > end) return HW_PASS;
    __u64 raw_wire = (__u64)((long)end - (long)eth);
    __u16 wire_len = raw_wire > 65535U ? 65535U : (__u16)raw_wire;
    __u16 type = hw_short(eth+12);
    __u32 ip_off = 14;
    const __u8 *ip = eth+14;
    int simple_hdr = 1;
#pragma unroll
    for (int v=0; v<2; v++) {
        if (type != 0x8100 && type != 0x88a8 && type != 0x9100) break;
        if (ip+4 > end) return HW_PASS;
        type = hw_short(ip+2);
        ip += 4;
        ip_off += 4;
        simple_hdr = 0;
    }
    // Reject evasive triple+ stacked VLAN tagging (RC-13).
    if (type == 0x8100 || type == 0x88a8 || type == 0x9100) return HW_INVALID;
    if (type == 0x0806) return hw_arp(ctx, ctx->ingress_ifindex, eth, ip, end);

    struct hw_tuple key = {};
    struct hw_xdp_meta meta = {.wire_len = wire_len};
    __u32 len;
    const __u8 *t;
    __u32 t_off = 0;
    int is_frag_hdr = 0;
    int is_more_frags = 0;
    __u32 mode = revision & 3U;

    if (type == 0x0800) {
        if (ip+20 > end) return HW_INVALID;
        __u32 ihl = (ip[0] & 15)*4;
        len = hw_short(ip+2);
        // Reject invalid IPv4 version, bad IHL, tot_len==0, or truncated frame (`RC-20`).
        if ((ip[0] >> 4) != 4 || ihl < 20 || len < ihl || ip+len > end) return HW_INVALID;
        if (ihl != 20) simple_hdr = 0;
        __builtin_memcpy(key.remote,ip+12,4);
        __builtin_memcpy(key.local,ip+16,4);
        key.family = 2;
        key.protocol = ip[9];
        __builtin_memcpy(meta.remote, key.remote, 4);
        __builtin_memcpy(meta.local, key.local, 4);
        meta.family = 2;
        meta.protocol = key.protocol;
        if (hw_quarantined(mode, revision, key.family, key.remote))
            return HW_QUARANTINED;

        __u16 frag = hw_short(ip+6) & 0x3fff;
        __u16 frag_off = frag & 0x1fff;
        // RFC 1858: IPv4 fragment offset==1 (8-byte offset) overwrites TCP flags.
        if (frag_off == 1 && ip[9] == 6) {
            meta.xdp_flags = HW_XDP_TINY_FRAG;
            hw_xdp_emit(ctx, &meta, 0);
            return HW_INVALID;
        }
        // Non-first trailing fragments skip transport header parsing before kernel reassembly.
        if (frag_off > 0) return HW_PASS;
        if (frag & 0x2000) {
            is_frag_hdr = 1;
            is_more_frags = 1;
            simple_hdr = 0;
        }
        len -= ihl;
        t = ip + ihl;
        t_off = ip_off + ihl;
    } else if (type == 0x86dd) {
        if (ip+40 > end) return HW_INVALID;
        if ((ip[0] >> 4) != 6) return HW_INVALID;
        __builtin_memcpy(key.remote,ip+8,16);
        __builtin_memcpy(key.local,ip+24,16);
        key.family = 10;
        key.protocol = ip[6];
        __builtin_memcpy(meta.remote, key.remote, 16);
        __builtin_memcpy(meta.local, key.local, 16);
        meta.family = 10;
        meta.protocol = key.protocol;
        if (hw_quarantined(mode, revision, key.family, key.remote))
            return HW_QUARANTINED;

        if (hw_mapped(ip+8) || hw_mapped(ip+24)) {
            meta.xdp_flags = HW_XDP_MAPPED_V6;
            hw_xdp_emit(ctx, &meta, 0);
            return HW_INVALID;
        }
        len = hw_short(ip+4);
        // Reject RFC 2675 payload_len==0 jumbogram or truncated frame (`RC-13`, `RC-20`).
        if (!len || ip+40+len > end) return HW_INVALID;
        t_off = ip_off + 40;
        t = ip+40;
        __u8 ext_cnt = 0;
#pragma clang loop unroll(disable)
        for (int i=0; i<6; i++) {
            if (key.protocol == 44) {
                // IPv6 Fragment Header (RFC 8200 / RFC 6980 / RC-13 / RC-20).
                if (len < 8 || t+8 > end) return HW_INVALID;
                simple_hdr = 0;
                ext_cnt++;
                __u16 foff = ((__u16)t[2] << 8) | (t[3] & 0xf8);
                __u8 more = t[3] & 1;
                __u8 next = t[0];
                // Reject offset==8 (1-unit RFC 1858 TCP flag-overwrite overlap).
                if (foff == 8) {
                    meta.ipv6_ext_headers = ext_cnt;
                    meta.xdp_flags = HW_XDP_TINY_FRAG;
                    hw_xdp_emit(ctx, &meta, 0);
                    return HW_INVALID;
                }
                if (foff > 8)
                    return hw_quarantined(mode, revision, key.family, key.remote) ? HW_QUARANTINED : HW_PASS;
                // First fragment (foff == 0): advance and inspect inner headers.
                // Distinguish atomic M==0 fragments (complete UDP!) from M==1 fragments (`RC-20`).
                is_frag_hdr = 1;
                if (more) is_more_frags = 1;
                key.protocol = next;
                len -= 8;
                t += 8;
                t_off += 8;
                continue;
            }
            if (key.protocol == 51) {
                // RFC 4302 IPv6 Authentication Header (plaintext framing, length = (hdr_len + 2) * 4 — `RC-20`).
                if (len < 12 || t+4 > end) return HW_INVALID;
                simple_hdr = 0;
                ext_cnt++;
                __u32 ext = ((__u32)t[1] + 2) * 4;
                if (ext < 12 || ext > len) return HW_INVALID;
                key.protocol = t[0];
                len -= ext;
                t += ext;
                t_off += ext;
                continue;
            }
            if (key.protocol != 0 && key.protocol != 43 && key.protocol != 60) break;
            if (len < 8 || t+4 > end) return HW_INVALID;
            simple_hdr = 0;
            ext_cnt++;
            if (key.protocol == 43 && !t[2] && t[3]) {
                meta.ipv6_ext_headers = ext_cnt;
                meta.xdp_flags = HW_XDP_RH0;
                hw_xdp_emit(ctx, &meta, 0);
                return HW_INVALID; // RH0
            }
            __u32 ext = ((__u32)t[1]+1)*8;
            if (ext > len) return HW_INVALID;
            key.protocol = t[0];
            len -= ext;
            t += ext;
            t_off += ext;
        }
        meta.ipv6_ext_headers = ext_cnt;
        meta.protocol = key.protocol;
        // More than 6 chained IPv6 extension headers remaining is evasive/invalid (V2-046).
        if (key.protocol == 0 || key.protocol == 43 || key.protocol == 44 ||
            key.protocol == 51 || key.protocol == 60) {
            meta.xdp_flags = HW_XDP_EXT_OVERFLOW;
            hw_xdp_emit(ctx, &meta, 0);
            return HW_INVALID;
        }
        if (key.protocol == 58) {
            // RFC 7112 / RFC 6980: Fragmented NDP (133..137) is a neighbor-spoofing evasion
            // and MUST return HW_CONFLICT so Autonomous+Strict both drop it (`RC-20`).
            if (is_frag_hdr && (len < 8 || t+1 > end ||
                (t[0] >= 133 && t[0] <= 137))) {
                meta.xdp_flags = HW_XDP_CONFLICT;
                hw_xdp_emit(ctx, &meta, 0);
                return HW_CONFLICT;
            }
            int ndp_rc = hw_ndp(ctx, ip_off, t_off, len);
            if (ndp_rc == HW_CONFLICT) {
                meta.xdp_flags = HW_XDP_CONFLICT;
                hw_xdp_emit(ctx, &meta, 0);
            }
            return ndp_rc;
        }
    } else return HW_PASS;

    // Enforce verified kernel XDP quarantine at line rate before transport processing
    // (0 userspace wakeups, automatically invalidated on rollout revision change).
    if (hw_quarantined(mode, revision, key.family, key.remote))
        return HW_QUARANTINED;

    if (key.protocol != 6 && key.protocol != 17) return HW_PASS;
    if (t+8 > end || len < 8) return HW_INVALID;

    __u32 thdr = 8;
    if (key.protocol == 6) {
        thdr = hw_tcp_valid(ctx, t_off, len, &meta);
        if (!thdr) {
            hw_xdp_emit(ctx, &meta, 0);
            return HW_INVALID;
        }
    }
    if (key.protocol == 17 && !is_more_frags && (hw_short(t+4) < 8 || hw_short(t+4) > len))
        return HW_INVALID;
    if (is_more_frags) return HW_PASS;

    key.port = hw_short(t);
    key.local_port = hw_short(t+2);
    meta.src_port = key.port;
    meta.dst_port = key.local_port;
    meta.payload_len = (len > thdr) ? (len - thdr) : 0;
    meta.pay_off = t_off + thdr;

    // Tier-00 fast-path: matched outbound client replies never wake userspace.
    const struct hw_seen *seen = bpf_map_lookup_elem(&hw_outgoing,&key);
    if (seen && seen->revision == revision && recent(bpf_ktime_get_ns(),seen->ts,120)) {
        HW_COUNT(xdp_replies);
        return HW_PASS;
    }
    if (hw_is_loopback(key.family, key.remote) || hw_is_loopback(key.family, key.local))
        return HW_PASS;

    // Check genuine local listening services populated by hearthd from /proc/net.
    struct hw_port_key pkey = {.port = key.local_port, .protocol = key.protocol};
    int is_open = bpf_map_lookup_elem(&hw_open_ports, &pkey) != 0;
    if (is_open) {
        meta.xdp_flags = HW_XDP_OPEN_PORT;
        // On open TCP ports, forward SYN/FIN/RST and data segments (<= 128 B preview) to
        // Tier-C ServiceGuard; empty established ACKs bypass with zero wakeups.
        if (key.protocol == 6 && (meta.payload_len > 0 || (meta.tcp_flags & 0x07)))
            hw_xdp_emit(ctx, &meta, meta.payload_len > 0);
        return HW_PASS;
    }

    // Closed port: check active in-kernel stateless SipHash-2-4 XDP_TX Mirage (Autonomous/Strict).
    const __u8 *m_eth = (void *)(long)ctx->data;
    const __u8 *m_end = (void *)(long)ctx->data_end;
    int mirage_l2_ok = m_eth + 14 <= m_end && !((m_eth[0] & 1) || (m_eth[6] & 1)) &&
                       key.port && key.local_port;
    if (key.protocol == 6 && mode >= HW_AUTONOMOUS && mirage_l2_ok) {
        __u32 zero = 0;
        const struct hw_mirage_cfg *cfg = bpf_map_lookup_elem(&hw_mirage_cfg, &zero);
        if (cfg && cfg->enabled && cfg->revision == revision) {
            struct hw_addr paddr = {.family = key.family};
            __builtin_memcpy(paddr.ip, key.remote, 16);
            __u64 boot_ns = bpf_ktime_get_boot_ns();
            __u64 mono_ns = bpf_ktime_get_ns();
            struct hw_rewrite_args r = {};

            // 1. Stateless cryptographic Mirage ACK verification (0 B per-port state!)
            // Strictly gate ZWP replies to pure ACK / PSH-ACK (never RST/FIN/SYN).
            if ((meta.tcp_flags & 0x17) == 0x10 &&
                hw_mirage_verify_ack(cfg, &meta, mono_ns)) {
                meta.xdp_flags = HW_XDP_MIRAGE_VERIFIED;
                hw_xdp_emit(ctx, &meta, meta.payload_len > 0);
                struct hw_mirage_peer *peer = bpf_map_lookup_elem(&hw_mirage_peers, &paddr);
                if (simple_hdr && peer && peer->revision == revision &&
                    peer->expires_boot > boot_ns &&
                    peer->zwp_sent < (__u32)peer->zwp_max) {
                    __u32 prev_zwp = peer->zwp_sent;
                    __sync_fetch_and_add(&peer->zwp_sent, 1);
                    if (peer->zwp_sent <= (__u32)peer->zwp_max) {
                        __u32 mix = (meta.tcp_ack - 1U) ^ (prev_zwp * 0x9e37U);
                        __u16 ip_id = (__u16)((mix ^ (mix >> 16) ^ meta.src_port ^ meta.dst_port) & 0xffffU);
                        if (!ip_id) ip_id = 1U;
                        r = (struct hw_rewrite_args){
                            .reply_seq = meta.tcp_ack,
                            .reply_ack = meta.tcp_seq + meta.payload_len,
                            .peer_tsval = meta.peer_tsval,
                            .ts_now = (__u32)(mono_ns / 1000000ULL),
                            .reply_win = hw_mirage_zwp_window(prev_zwp, peer->window),
                            .ip_id = ip_id,
                            .family = key.family,
                            .ttl = peer->ttl,
                            .reply_flags = 0x10,
                            .persona_id = peer->persona_id,
                            .has_peer_ts = meta.has_peer_ts,
                        };
                        if (hw_mirage_rewrite(ctx, &r)) return HW_MIRAGE_SENT;
                    }
                }
                return HW_MIRAGE_DROP;
            }

            // 2. Armed Mirage SYN-ACK challenge (strictly budget-capped by InboundSentinel)
            if ((meta.tcp_flags & 0x3f) == 0x02) {
                struct hw_mirage_peer *peer = bpf_map_lookup_elem(&hw_mirage_peers, &paddr);
                if (simple_hdr && peer && peer->revision == revision &&
                    peer->expires_boot > boot_ns &&
                    peer->synack_sent < (__u32)peer->synack_max) {
                    __sync_fetch_and_add(&peer->synack_sent, 1);
                    if (peer->synack_sent <= (__u32)peer->synack_max) {
                        __u32 isn = hw_mirage_isn(cfg, &meta, mono_ns / 60000000000ULL,
                                                  peer->persona_id);
                        __u16 ip_id = (__u16)((isn ^ (isn >> 16) ^ meta.src_port ^ meta.dst_port) & 0xffffU);
                        if (!ip_id) ip_id = 1U;
                        r = (struct hw_rewrite_args){
                            .reply_seq = isn,
                            .reply_ack = meta.tcp_seq + 1U,
                            .peer_tsval = meta.peer_tsval,
                            .ts_now = (__u32)(mono_ns / 1000000ULL),
                            .reply_win = peer->window,
                            .ip_id = ip_id,
                            .family = key.family,
                            .ttl = peer->ttl,
                            .reply_flags = 0x12,
                            .persona_id = peer->persona_id,
                            .has_peer_ts = meta.has_peer_ts,
                        };
                        if (hw_mirage_rewrite(ctx, &r)) {
                            meta.xdp_flags = HW_XDP_MIRAGE_TX;
                            hw_xdp_emit(ctx, &meta, 0);
                            return HW_MIRAGE_SENT;
                        }
                    }
                }
            }
        }
    }

    // Emit unsolicited closed-port TCP/UDP probe metadata to InboundSentinel (ShadowSketch /
    // 24h e-TRW / PrefixSketch / stealth flag detection).
    hw_xdp_emit(ctx, &meta, 0);
    return HW_PASS;
}

SEC("xdp")
int wall_xdp(struct xdp_md *ctx) {
    __u32 revision = hw_revision();
    __u32 mode = revision & 3;
    if (!mode) return XDP_PASS;
    HW_COUNT(xdp_observed);
    int check = hw_inspect(ctx,revision);
    if (check == HW_PASS) return XDP_PASS;
    if (check == HW_MIRAGE_SENT) return XDP_TX;
    if (check == HW_QUARANTINED || check == HW_MIRAGE_DROP) {
        HW_COUNT(xdp_dropped);
        return XDP_DROP;
    }
    HW_COUNT(xdp_anomalies);
    if (check == HW_CONFLICT) {
        HW_COUNT(neighbor_conflicts);
        // Drop verified pinned-neighbor ARP/NDP spoofing in both Autonomous and Strict (RC-13).
        if (mode >= HW_AUTONOMOUS) {
            HW_COUNT(xdp_dropped);
            return XDP_DROP;
        }
        return XDP_PASS;
    }
    // Host-wide malformed packet drops remain gated to managed Strict mode.
    if (mode != HW_STRICT) return XDP_PASS;
    HW_COUNT(xdp_dropped);
    return XDP_DROP;
}
