// SPDX-License-Identifier: GPL-2.0-only
/*
 * HearthWall Pillar A — Production CO-RE XDP Stateful Fast-Path Blueprint
 * (HearthAV Research Branch 3, Cycle 8 — Pillar G: H14)
 *
 * Implements:
 *   1. SipHash-2-4 canonical 5-tuple lookup in BPF_MAP_TYPE_LRU_PERCPU_HASH
 *      backed by a priority-pinned tier >= 2 protection map (eviction guard).
 *   2. Stateless SipHash-2-4 SYN-cookie generation (in-place XDP_TX SYN-ACK)
 *      and 2-minute sliding-window verification under SYN flood (0 slots used).
 *   3. RFC 5722 / RFC 6946 / RFC 8200 / RFC 4038 IPv6 early drops:
 *      RH0, bounded ext-header depth/loop/order, PadN abuse, atomic frag,
 *      and wire IPv4-mapped IPv6 (::ffff:0:0/96).
 *   4. IPv4 header/tiny-fragment & TCP illegal-flag / bad-header / bad-option
 *      early drop at wire rate before sk_buff allocation.
 *   5. Bounded 1,024-slot L2/L3 ARP / NDP / Rogue IPv6 RA fast lookup guard.
 *   6. XDP-plane Dual-Plane Cross-View canonical 5-tuple counter export for
 *      reconciliation against LSM socket observations in hearth-crossview.
 *
 * Verifier guarantees:
 *   - Every function stack frame <= 512 bytes (verified via -Wframe-larger-than=512).
 *   - Strictly bounded loops only; zero recursion; zero dynamic allocation.
 *   - Exact ABI parity with research_firewall/blue/hw_stateful_core.h and
 *     HearthAV/core/bpf/include/hearth_maps.h.
 */

#ifndef HW_BPF_SHIM
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/if_arp.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/icmpv6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#endif

/* =========================================================================
 * Pillar A & D Constants (Exact Parity with hw_stateful_core.h / hw_apt_behavior.h)
 * ========================================================================= */

#define HW_XDP_PRIO_SYN_UNVERIFIED   0U
#define HW_XDP_PRIO_NEW_UDP          1U
#define HW_XDP_PRIO_ESTABLISHED      2U
#define HW_XDP_PRIO_PINNED           3U

#define HW_XDP_TCP_CLOSED            0U
#define HW_XDP_TCP_SYN_SENT          2U
#define HW_XDP_TCP_SYN_RECV          3U
#define HW_XDP_TCP_ESTABLISHED       4U
#define HW_XDP_TCP_FIN_WAIT_1        5U
#define HW_XDP_TCP_TIME_WAIT         10U

#define HW_XDP_CFG_STRICT_IP_CSUM    (1U << 0)
#define HW_XDP_CFG_STRICT_L4_CSUM    (1U << 1)
#define HW_XDP_CFG_DROP_ATOMIC_FRAG  (1U << 2)
#define HW_XDP_CFG_FORCE_SYNCOOKIE   (1U << 3)
#define HW_XDP_CFG_DROP_V4MAPPED_V6  (1U << 4)
#define HW_XDP_CFG_ENFORCE_L2_GUARD  (1U << 5)

/* Exact reason code parity with hw_stateful_core.h & hw_apt_behavior.h */
#define HW_XDP_REASON_OK                     0U
#define HW_XDP_REASON_SYNCOOKIE_CHALLENGE    3U
#define HW_XDP_REASON_SYNCOOKIE_PROMOTED     4U
#define HW_XDP_REASON_IP_TRUNCATED           100U
#define HW_XDP_REASON_IP_BAD_VERSION         101U
#define HW_XDP_REASON_IP_BAD_IHL             102U
#define HW_XDP_REASON_IP_BAD_LEN             103U
#define HW_XDP_REASON_IP_BAD_CHECKSUM        104U
#define HW_XDP_REASON_IP_BAD_TTL             105U
#define HW_XDP_REASON_FRAG_TINY              110U
#define HW_XDP_REASON_IPV6_RH0               120U
#define HW_XDP_REASON_IPV6_EXT_TOO_DEEP      121U
#define HW_XDP_REASON_IPV6_EXT_LOOP          122U
#define HW_XDP_REASON_IPV6_EXT_ORDER         123U
#define HW_XDP_REASON_IPV6_EXT_MALFORMED     124U
#define HW_XDP_REASON_IPV6_ATOMIC_FRAG       125U
#define HW_XDP_REASON_IPV6_PAD_ABUSE         126U
#define HW_XDP_REASON_IPV6_V4MAPPED          127U
#define HW_XDP_REASON_TCP_BAD_OFFSET         200U
#define HW_XDP_REASON_TCP_BAD_PORT           201U
#define HW_XDP_REASON_TCP_BAD_FLAGS          203U
#define HW_XDP_REASON_TCP_BAD_OPTIONS        204U
#define HW_XDP_REASON_TCP_SYN_DATA           205U
#define HW_XDP_REASON_SYNCOOKIE_INVALID      218U
#define HW_XDP_REASON_UDP_BAD_LEN            300U
#define HW_XDP_REASON_UDP_BAD_PORT           301U
#define HW_XDP_REASON_TABLE_PRESSURE         320U

/* L2/L3 Neighbor reasons (exact parity with hw_apt_behavior.h) */
#define HW_XDP_REASON_ARP_SPOOF              401U
#define HW_XDP_REASON_NDP_SPOOF              402U
#define HW_XDP_REASON_ROGUE_IPV6_RA          403U

#define HW_XDP_L2_FLAG_IS_GATEWAY            (1U << 0)
#define HW_XDP_L2_FLAG_DHCP_AUTH             (1U << 2)

/* Bounded protocol walker limits (guaranteed verifier termination) */
#define HW_XDP_MAX_VLAN_TAGS         2
#define HW_XDP_IPV6_MAX_EXT_HDRS     6
#define HW_XDP_IPV6_MAX_OPT_ITERS    8
#define HW_XDP_TCP_MAX_OPT_ITERS     8
#define HW_XDP_IPV6_MAX_PAD_TOTAL    16U

/* IPv6 extension next-header values */
#define HW_NEXTHDR_HOP               0U
#define HW_NEXTHDR_TCP               6U
#define HW_NEXTHDR_UDP               17U
#define HW_NEXTHDR_ROUTING           43U
#define HW_NEXTHDR_FRAGMENT          44U
#define HW_NEXTHDR_ESP               50U
#define HW_NEXTHDR_AUTH              51U
#define HW_NEXTHDR_ICMPV6            58U
#define HW_NEXTHDR_NONE              59U
#define HW_NEXTHDR_DEST              60U

/* TCP flag bits */
#define HW_TCP_FIN                   0x01U
#define HW_TCP_SYN                   0x02U
#define HW_TCP_RST                   0x04U
#define HW_TCP_PSH                   0x08U
#define HW_TCP_ACK                   0x10U
#define HW_TCP_URG                   0x20U

/* Map capacities aligned with Pillar A & D fixed-slab budgets */
#define HW_XDP_FLOW_MAX_ENTRIES      65536U
#define HW_XDP_PINNED_MAX_ENTRIES    16384U
#define HW_XDP_NEIGHBOR_MAX_ENTRIES  1024U
#define HW_XDP_CROSSVIEW_MAX_ENTRIES 32768U

/* =========================================================================
 * ABI-Locked Map Key / Value Structures (Zero Implicit Padding Holes)
 * ========================================================================= */

/* Runtime XDP configuration written by hearthd (read-only from BPF) */
struct hw_xdp_cfg {
    __u64 sip_k0;               /* Boot-random SipHash-2-4 secret key lo */
    __u64 sip_k1;               /* Boot-random SipHash-2-4 secret key hi */
    __u32 flags;                /* HW_XDP_CFG_* bitmask */
    __u32 syn_pressure_thresh;  /* Half-open SYN count triggering SYN-cookies */
    __u32 crossview_epoch;      /* Monotonic Cross-View audit epoch */
    __u32 reserved;
};
_Static_assert(sizeof(struct hw_xdp_cfg) == 32, "hw_xdp_cfg ABI");

/* Canonical 5-tuple key (40 B, zero padding holes) */
struct hw_xdp_flow_key {
    __u8  src_ip[16];           /* IPv4 in [0..3] with [4..15]=0, or IPv6 */
    __u8  dst_ip[16];           /* IPv4 in [0..3] with [4..15]=0, or IPv6 */
    __u16 sport;                /* Host byte order */
    __u16 dport;                /* Host byte order */
    __u8  family;               /* AF_INET (2) or AF_INET6 (10) */
    __u8  proto;                /* IPPROTO_TCP (6), UDP (17), ICMP(v6) */
    __u16 reserved;
};
_Static_assert(sizeof(struct hw_xdp_flow_key) == 40, "hw_xdp_flow_key ABI");

/* Compact XDP flow state (64 B, cache-line aligned, zero padding holes) */
struct hw_xdp_flow_entry {
    __u64 flow_hash;            /* 64-bit SipHash-2-4 canonical flow hash */
    __u64 last_seen_ns;         /* bpf_ktime_get_ns() */
    __u64 pkts_in;              /* Ingress packet counter */
    __u64 bytes_in;             /* Ingress byte counter */
    __u32 last_seq;             /* Last observed TCP sequence number */
    __u32 last_ack;             /* Last observed TCP ack number */
    __u16 mss;                  /* Observed MSS or 1460 default */
    __u8  tcp_state;            /* HW_XDP_TCP_* */
    __u8  prio_tier;            /* HW_XDP_PRIO_* (0..3) */
    __u8  pinned;               /* 1 if priority-pinned against eviction */
    __u8  syn_cookie_promoted;  /* 1 if promoted via valid SYN cookie */
    __u8  ttl_baseline;         /* Initial observed TTL/hop-limit */
    __u8  flags;                /* Internal flow flags */
    __u64 reserved;
    __u64 reserved2;
};
_Static_assert(sizeof(struct hw_xdp_flow_entry) == 64, "hw_xdp_flow_entry ABI");

/* L2/L3 ARP/NDP/Rogue-RA neighbor table key (24 B) & value (24 B) */
struct hw_xdp_neighbor_key {
    __u32 ifindex;
    __u8  family;               /* AF_INET (2) or AF_INET6 (10) */
    __u8  pad[3];
    __u8  ip[16];               /* IPv4 in [0..3], IPv6 in [0..15] */
};
_Static_assert(sizeof(struct hw_xdp_neighbor_key) == 24, "hw_xdp_neighbor_key ABI");

struct hw_xdp_neighbor_val {
    __u64 last_seen_ns;
    __u8  mac[6];
    __u8  flags;                /* HW_XDP_L2_FLAG_* */
    __u8  pinned;               /* 1 = immutable gateway/DHCP pin */
    __u32 flap_count;
    __u32 reserved;
};
_Static_assert(sizeof(struct hw_xdp_neighbor_val) == 24, "hw_xdp_neighbor_val ABI");

/* Dual-Plane Cross-View 5-tuple observation value (40 B) */
struct hw_xdp_crossview_val {
    __u64 pkts;
    __u64 bytes;
    __u64 first_seen_ns;
    __u64 last_seen_ns;
    __u32 epoch;
    __u32 ifindex;
};
_Static_assert(sizeof(struct hw_xdp_crossview_val) == 40, "hw_xdp_crossview_val ABI");

/* Per-CPU XDP telemetry & flood-pressure counters (96 B) */
struct hw_xdp_stats {
    __u64 pkts_total;
    __u64 pkts_passed;
    __u64 pkts_dropped;
    __u64 syncookies_issued;
    __u64 syncookies_validated;
    __u64 syncookies_rejected;
    __u64 syn_unverified_approx;
    __u64 pinned_hits;
    __u64 ipv6_ext_dropped;
    __u64 tcp_bad_dropped;
    __u64 l2_spoof_dropped;
    __u64 crossview_exported;
};
_Static_assert(sizeof(struct hw_xdp_stats) == 96, "hw_xdp_stats ABI");

/* =========================================================================
 * eBPF Map Definitions
 * ========================================================================= */

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, __u32);
    __type(value, struct hw_xdp_cfg);
} hw_xdp_cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
    __uint(max_entries, HW_XDP_FLOW_MAX_ENTRIES);
    __type(key, struct hw_xdp_flow_key);
    __type(value, struct hw_xdp_flow_entry);
} hw_xdp_flow_lru SEC(".maps");

/* Priority-pinned tier >= 2 guard map: flood traffic can never evict these */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, HW_XDP_PINNED_MAX_ENTRIES);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct hw_xdp_flow_key);
    __type(value, struct hw_xdp_flow_entry);
} hw_xdp_pinned_map SEC(".maps");

/* Bounded 1,024-slot L2/L3 neighbor & authorized IPv6 router table */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, HW_XDP_NEIGHBOR_MAX_ENTRIES);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct hw_xdp_neighbor_key);
    __type(value, struct hw_xdp_neighbor_val);
} hw_xdp_neighbor_map SEC(".maps");

/* XDP-plane Cross-View 5-tuple export map (reconciled vs hw_lsm_crossview_map) */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, HW_XDP_CROSSVIEW_MAX_ENTRIES);
    __type(key, struct hw_xdp_flow_key);
    __type(value, struct hw_xdp_crossview_val);
} hw_xdp_crossview_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct hw_xdp_stats);
} hw_xdp_stats_map SEC(".maps");

/* =========================================================================
 * Verifier-Safe SipHash-2-4 (Fixed-Block, Zero Variable Loops)
 * ========================================================================= */

static __always_inline __u64 hw_xdp_rotl64(__u64 x, __u32 b) {
    return (x << b) | (x >> (64U - b));
}

#define HW_XDP_SIPROUND(v0, v1, v2, v3)            \
    do {                                           \
        (v0) += (v1);                              \
        (v1) = hw_xdp_rotl64((v1), 13U);           \
        (v1) ^= (v0);                              \
        (v0) = hw_xdp_rotl64((v0), 32U);           \
        (v2) += (v3);                              \
        (v3) = hw_xdp_rotl64((v3), 16U);           \
        (v3) ^= (v2);                              \
        (v0) += (v3);                              \
        (v3) = hw_xdp_rotl64((v3), 21U);           \
        (v3) ^= (v0);                              \
        (v2) += (v1);                              \
        (v1) = hw_xdp_rotl64((v1), 17U);           \
        (v1) ^= (v2);                              \
        (v2) = hw_xdp_rotl64((v2), 32U);           \
    } while (0)

static __always_inline __u64 hw_xdp_siphash24_40b(__u64 k0, __u64 k1,
                                                  const struct hw_xdp_flow_key *k) {
    __u64 v0 = k0 ^ 0x736f6d6570736575ULL;
    __u64 v1 = k1 ^ 0x646f72616e646f6dULL;
    __u64 v2 = k0 ^ 0x6c7967656e657261ULL;
    __u64 v3 = k1 ^ 0x7465646279746573ULL;
    __u64 w[5];

    __builtin_memcpy(w, k, 40);

#if defined(__clang__)
#pragma unroll
#endif
    for (int i = 0; i < 5; i++) {
        __u64 m = w[i];
        v3 ^= m;
        HW_XDP_SIPROUND(v0, v1, v2, v3);
        HW_XDP_SIPROUND(v0, v1, v2, v3);
        v0 ^= m;
    }

    __u64 b = (40ULL << 56);
    v3 ^= b;
    HW_XDP_SIPROUND(v0, v1, v2, v3);
    HW_XDP_SIPROUND(v0, v1, v2, v3);
    v0 ^= b;

    v2 ^= 0xffULL;
    HW_XDP_SIPROUND(v0, v1, v2, v3);
    HW_XDP_SIPROUND(v0, v1, v2, v3);
    HW_XDP_SIPROUND(v0, v1, v2, v3);
    HW_XDP_SIPROUND(v0, v1, v2, v3);
    return v0 ^ v1 ^ v2 ^ v3;
}

static __always_inline __u32 hw_xdp_compute_syncookie(const struct hw_xdp_cfg *cfg,
                                                      const struct hw_xdp_flow_key *k,
                                                      __u32 time_bucket,
                                                      __u32 mss_idx) {
    __u64 h = hw_xdp_siphash24_40b(cfg->sip_k0 ^ ((__u64)time_bucket << 32),
                                   cfg->sip_k1 ^ (__u64)(mss_idx & 0x03U),
                                   k);
    /* Embed 2-bit MSS class in bits [25:24], 6-bit time bucket in [31:26] */
    __u32 tag = (__u32)(h & 0x00FFFFFFU);
    return ((time_bucket & 0x3FU) << 26) | ((mss_idx & 0x03U) << 24) | tag;
}

static __always_inline int hw_xdp_verify_syncookie(const struct hw_xdp_cfg *cfg,
                                                   const struct hw_xdp_flow_key *k,
                                                   __u32 cookie_val,
                                                   __u32 now_bucket) {
    __u32 mss_idx = (cookie_val >> 24) & 0x03U;
    __u32 c0 = hw_xdp_compute_syncookie(cfg, k, now_bucket, mss_idx);
    if (cookie_val == c0)
        return 1;
    __u32 c1 = hw_xdp_compute_syncookie(cfg, k, now_bucket - 1U, mss_idx);
    return cookie_val == c1;
}

/* =========================================================================
 * Checksum & Packet Header Helpers
 * ========================================================================= */

static __always_inline __u16 hw_xdp_csum_fold(__u32 sum) {
    sum = (sum & 0xffffU) + (sum >> 16);
    sum = (sum & 0xffffU) + (sum >> 16);
    return (__u16)~sum;
}

static __always_inline __u16 hw_xdp_ipv4_hdr_csum(const struct iphdr *iph) {
    const __u16 *p = (const __u16 *)iph;
    __u32 sum = 0;

#if defined(__clang__)
#pragma unroll
#endif
    for (int i = 0; i < 10; i++) {
        sum += p[i];
    }
    return hw_xdp_csum_fold(sum);
}

static __always_inline int hw_xdp_is_v4mapped_v6(const __u8 a[16]) {
    return a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] == 0 &&
           a[4] == 0 && a[5] == 0 && a[6] == 0 && a[7] == 0 &&
           a[8] == 0 && a[9] == 0 && a[10] == 0xff && a[11] == 0xff;
}

/* Check TCP header flags & bounded TCP options walk */
static __always_inline __u32 hw_xdp_validate_tcp(const struct tcphdr *tcph,
                                                 const void *data_end,
                                                 __u32 l4_len) {
    __u32 hdr_len = (__u32)tcph->doff * 4U;
    if (hdr_len < 20U || hdr_len > 60U || hdr_len > l4_len)
        return HW_XDP_REASON_TCP_BAD_OFFSET;
    if ((const void *)((const __u8 *)tcph + hdr_len) > data_end)
        return HW_XDP_REASON_TCP_BAD_OFFSET;
    if (tcph->source == 0 || tcph->dest == 0)
        return HW_XDP_REASON_TCP_BAD_PORT;

    __u8 flags = ((const __u8 *)tcph)[13];
    __u8 core = flags & 0x3fU;
    if (core == 0U)
        return HW_XDP_REASON_TCP_BAD_FLAGS; /* NULL scan */
    if ((core & (HW_TCP_SYN | HW_TCP_FIN)) == (HW_TCP_SYN | HW_TCP_FIN))
        return HW_XDP_REASON_TCP_BAD_FLAGS;
    if ((core & (HW_TCP_SYN | HW_TCP_RST)) == (HW_TCP_SYN | HW_TCP_RST))
        return HW_XDP_REASON_TCP_BAD_FLAGS;
    if ((core & (HW_TCP_FIN | HW_TCP_RST)) == (HW_TCP_FIN | HW_TCP_RST))
        return HW_XDP_REASON_TCP_BAD_FLAGS;
    if ((core & HW_TCP_FIN) && !(core & HW_TCP_ACK))
        return HW_XDP_REASON_TCP_BAD_FLAGS;
    if ((core & HW_TCP_URG) && !(core & HW_TCP_ACK))
        return HW_XDP_REASON_TCP_BAD_FLAGS;
    if ((core & (HW_TCP_FIN | HW_TCP_PSH | HW_TCP_URG)) ==
        (HW_TCP_FIN | HW_TCP_PSH | HW_TCP_URG))
        return HW_XDP_REASON_TCP_BAD_FLAGS; /* XMAS scan */

    /* Pure SYN carrying payload data (non-TFO desync / SYN-data injection) */
    if ((core & HW_TCP_SYN) && !(core & HW_TCP_ACK) && l4_len > hdr_len)
        return HW_XDP_REASON_TCP_SYN_DATA;

    /* Bounded TCP option framing check */
    if (hdr_len > 20U) {
        const __u8 *opt = (const __u8 *)tcph + 20;
        const __u8 *opt_end = (const __u8 *)tcph + hdr_len;
        __u32 pos = 0;
        __u32 max_opts = hdr_len - 20U;

#if defined(__clang__)
#pragma unroll
#endif
        for (int i = 0; i < HW_XDP_TCP_MAX_OPT_ITERS; i++) {
            if (pos >= max_opts)
                break;
            const __u8 *p = opt + pos;
            if ((const void *)(p + 1) > data_end || p >= opt_end)
                return HW_XDP_REASON_TCP_BAD_OPTIONS;
            __u8 kind = *p;
            if (kind == 0U) /* EOL */
                break;
            if (kind == 1U) { /* NOP */
                pos += 1U;
                continue;
            }
            if ((const void *)(p + 2) > data_end || p + 1 >= opt_end)
                return HW_XDP_REASON_TCP_BAD_OPTIONS;
            __u8 olen = *(p + 1);
            if (olen < 2U || pos + olen > max_opts)
                return HW_XDP_REASON_TCP_BAD_OPTIONS;
            pos += olen;
        }
    }
    return HW_XDP_REASON_OK;
}

/* Bounded RFC 8200 Pad1/PadN abuse check for Hop-by-Hop / DestOpts */
static __always_inline int hw_xdp_ipv6_pad_abuse(const __u8 *opt_start,
                                                 __u32 opt_bytes,
                                                 const void *data_end) {
    __u32 pos = 0;
    __u32 pad_total = 0;

#if defined(__clang__)
#pragma unroll
#endif
    for (int i = 0; i < HW_XDP_IPV6_MAX_OPT_ITERS; i++) {
        if (pos >= opt_bytes)
            break;
        const __u8 *p = opt_start + pos;
        if ((const void *)(p + 1) > data_end)
            return 1;
        __u8 otype = *p;
        if (otype == 0U) { /* Pad1 */
            pad_total += 1U;
            pos += 1U;
        } else {
            if ((const void *)(p + 2) > data_end)
                return 1;
            __u8 olen = *(p + 1);
            if (pos + 2U + olen > opt_bytes)
                return 1;
            if (otype == 1U) { /* PadN */
                if (olen > 7U)
                    return 1;
                pad_total += 2U + olen;
            }
            pos += 2U + olen;
        }
        if (pad_total > HW_XDP_IPV6_MAX_PAD_TOTAL)
            return 1;
    }
    return 0;
}

/* Bounded IPv6 extension-header chain parser (RFC 5722 / 6946 / 8200) */
static __always_inline __u32 hw_xdp_walk_ipv6_ext(const void *data,
                                                  const void *data_end,
                                                  __u32 *off_io,
                                                  __u8 *proto_io,
                                                  __u32 cfg_flags) {
    __u8 nh = *proto_io;
    __u32 off = *off_io;
    __u32 seen_mask = 0;

#if defined(__clang__)
#pragma unroll
#endif
    for (int i = 0; i < HW_XDP_IPV6_MAX_EXT_HDRS; i++) {
        if (nh == HW_NEXTHDR_TCP || nh == HW_NEXTHDR_UDP || nh == HW_NEXTHDR_ICMPV6)
            break;

        if (nh == HW_NEXTHDR_HOP) {
            if (i != 0)
                return HW_XDP_REASON_IPV6_EXT_ORDER;
            if (seen_mask & (1U << 0))
                return HW_XDP_REASON_IPV6_EXT_LOOP;
            seen_mask |= (1U << 0);
        } else if (nh == HW_NEXTHDR_ROUTING) {
            if (seen_mask & (1U << 1))
                return HW_XDP_REASON_IPV6_EXT_LOOP;
            seen_mask |= (1U << 1);
        } else if (nh == HW_NEXTHDR_FRAGMENT) {
            if (seen_mask & (1U << 2))
                return HW_XDP_REASON_IPV6_EXT_LOOP;
            seen_mask |= (1U << 2);
        } else if (nh == HW_NEXTHDR_DEST) {
            if (seen_mask & (1U << 3))
                return HW_XDP_REASON_IPV6_EXT_LOOP;
            seen_mask |= (1U << 3);
        } else if (nh == HW_NEXTHDR_NONE) {
            return HW_XDP_REASON_IPV6_EXT_MALFORMED;
        } else {
            break;
        }

        const __u8 *hdr = (const __u8 *)data + off;
        if ((const void *)(hdr + 8) > data_end)
            return HW_XDP_REASON_IPV6_EXT_MALFORMED;

        __u8 next_nh = hdr[0];
        if (nh == HW_NEXTHDR_FRAGMENT) {
            __u16 frag_field = ((__u16)hdr[2] << 8) | hdr[3];
            __u16 frag_off = frag_field >> 3;
            __u16 mf = frag_field & 0x0001U;
            if ((cfg_flags & HW_XDP_CFG_DROP_ATOMIC_FRAG) && frag_off == 0U && mf == 0U)
                return HW_XDP_REASON_IPV6_ATOMIC_FRAG;
            off += 8U;
            nh = next_nh;
            continue;
        }

        if (nh == HW_NEXTHDR_ROUTING) {
            __u8 routing_type = hdr[2];
            if (routing_type == 0U) /* RFC 5095 RH0 forbidden */
                return HW_XDP_REASON_IPV6_RH0;
        }

        __u32 ext_len = ((__u32)hdr[1] + 1U) * 8U;
        if (ext_len > 128U || (const void *)(hdr + ext_len) > data_end)
            return HW_XDP_REASON_IPV6_EXT_MALFORMED;

        if ((nh == HW_NEXTHDR_HOP || nh == HW_NEXTHDR_DEST) && ext_len > 2U) {
            if (hw_xdp_ipv6_pad_abuse(hdr + 2, ext_len - 2U, data_end))
                return HW_XDP_REASON_IPV6_PAD_ABUSE;
        }

        off += ext_len;
        nh = next_nh;
    }

    if (nh == HW_NEXTHDR_HOP || nh == HW_NEXTHDR_ROUTING ||
        nh == HW_NEXTHDR_FRAGMENT || nh == HW_NEXTHDR_DEST)
        return HW_XDP_REASON_IPV6_EXT_TOO_DEEP;

    *off_io = off;
    *proto_io = nh;
    return HW_XDP_REASON_OK;
}

/* =========================================================================
 * L2/L3 ARP, NDP & Rogue IPv6 RA Fast Lookup Guard
 * ========================================================================= */

static __always_inline int hw_xdp_mac_equal(const __u8 a[6], const __u8 b[6]) {
    return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] &&
           a[3] == b[3] && a[4] == b[4] && a[5] == b[5];
}

static __always_inline int hw_xdp_check_arp(const struct xdp_md *ctx,
                                            const struct ethhdr *eth,
                                            const void *l3,
                                            const void *data_end,
                                            struct hw_xdp_stats *st) {
    /* Ethernet (1) + IPv4 (0x0800) ARP payload = 28 bytes */
    const __u8 *arp = (const __u8 *)l3;
    if ((const void *)(arp + 28) > data_end)
        return XDP_DROP;

    __u16 op = ((__u16)arp[6] << 8) | arp[7];
    if (op != 2U) /* Only guard ARP Replies / Gratuitous ARP */
        return XDP_PASS;

    struct hw_xdp_neighbor_key nkey = {};
    nkey.ifindex = ctx->ingress_ifindex;
    nkey.family = 2; /* AF_INET */
    __builtin_memcpy(nkey.ip, arp + 14, 4); /* sender protocol address */

    struct hw_xdp_neighbor_val *nv = bpf_map_lookup_elem(&hw_xdp_neighbor_map, &nkey);
    if (!nv)
        return XDP_PASS;

    /* Verify ARP sender MAC and Ethernet source MAC match pinned neighbor */
    if (!hw_xdp_mac_equal(nv->mac, arp + 8) || !hw_xdp_mac_equal(nv->mac, eth->h_source)) {
        if (nv->pinned || (nv->flags & HW_XDP_L2_FLAG_IS_GATEWAY)) {
            __sync_fetch_and_add(&nv->flap_count, 1);
            if (st) {
                st->l2_spoof_dropped++;
                st->pkts_dropped++;
            }
            return XDP_DROP;
        }
    }
    return XDP_PASS;
}

static __always_inline int hw_xdp_check_icmpv6_l2(const struct xdp_md *ctx,
                                                  const struct ethhdr *eth,
                                                  const struct ipv6hdr *ip6h,
                                                  const void *l4,
                                                  const void *data_end,
                                                  struct hw_xdp_stats *st) {
    const struct icmp6hdr *ic6 = (const struct icmp6hdr *)l4;
    if ((const void *)(ic6 + 1) > data_end)
        return XDP_DROP;

    /* Type 134: IPv6 Router Advertisement (Rogue RA guard) */
    if (ic6->icmp6_type == 134U) {
        struct hw_xdp_neighbor_key nkey = {};
        nkey.ifindex = ctx->ingress_ifindex;
        nkey.family = 10; /* AF_INET6 */
        __builtin_memcpy(nkey.ip, &ip6h->saddr, 16);

        struct hw_xdp_neighbor_val *nv = bpf_map_lookup_elem(&hw_xdp_neighbor_map, &nkey);
        if (!nv || !(nv->flags & HW_XDP_L2_FLAG_IS_GATEWAY) ||
            !hw_xdp_mac_equal(nv->mac, eth->h_source)) {
            if (st) {
                st->l2_spoof_dropped++;
                st->pkts_dropped++;
            }
            return XDP_DROP;
        }
        return XDP_PASS;
    }

    /* Type 136: Neighbor Advertisement (NDP spoof guard) */
    if (ic6->icmp6_type == 136U) {
        const __u8 *target_ip = (const __u8 *)l4 + 8;
        if ((const void *)(target_ip + 16) > data_end)
            return XDP_DROP;

        struct hw_xdp_neighbor_key nkey = {};
        nkey.ifindex = ctx->ingress_ifindex;
        nkey.family = 10; /* AF_INET6 */
        __builtin_memcpy(nkey.ip, target_ip, 16);

        struct hw_xdp_neighbor_val *nv = bpf_map_lookup_elem(&hw_xdp_neighbor_map, &nkey);
        if (nv && (nv->pinned || (nv->flags & HW_XDP_L2_FLAG_IS_GATEWAY)) &&
            !hw_xdp_mac_equal(nv->mac, eth->h_source)) {
            __sync_fetch_and_add(&nv->flap_count, 1);
            if (st) {
                st->l2_spoof_dropped++;
                st->pkts_dropped++;
            }
            return XDP_DROP;
        }
    }
    return XDP_PASS;
}

/* =========================================================================
 * In-Place Stateless SYN-ACK Builder (XDP_TX, IPv4 Fast-Path)
 * ========================================================================= */

static __noinline int hw_xdp_tx_syncookie_v4(struct ethhdr *eth,
                                             struct iphdr *iph,
                                             struct tcphdr *tcph,
                                             __u32 cookie_seq,
                                             const void *data_end) {
    if ((const void *)(tcph + 1) > data_end)
        return XDP_DROP;

    /* Swap Ethernet MACs */
    __u8 tmp_mac[6];
    __builtin_memcpy(tmp_mac, eth->h_source, 6);
    __builtin_memcpy(eth->h_source, eth->h_dest, 6);
    __builtin_memcpy(eth->h_dest, tmp_mac, 6);

    /* Swap IPv4 source and destination */
    __be32 tmp_ip = iph->saddr;
    iph->saddr = iph->daddr;
    iph->daddr = tmp_ip;
    iph->ttl = 64;
    iph->check = 0;
    iph->check = hw_xdp_ipv4_hdr_csum(iph);

    /* Swap TCP ports and populate stateless SYN-ACK */
    __be16 tmp_port = tcph->source;
    tcph->source = tcph->dest;
    tcph->dest = tmp_port;

    __u32 client_seq = bpf_ntohl(tcph->seq);
    tcph->ack_seq = bpf_htonl(client_seq + 1U);
    tcph->seq = bpf_htonl(cookie_seq);
    ((__u8 *)tcph)[13] = (HW_TCP_SYN | HW_TCP_ACK);
    tcph->window = bpf_htons(65535);
    tcph->urg_ptr = 0;
    tcph->check = 0;

    /* Compute exact IPv4 TCP pseudo-header + 20B base header checksum */
    __u32 sum = 0;
    __u16 saddr_lo = (__u16)(iph->saddr & 0xffffU);
    __u16 saddr_hi = (__u16)(iph->saddr >> 16);
    __u16 daddr_lo = (__u16)(iph->daddr & 0xffffU);
    __u16 daddr_hi = (__u16)(iph->daddr >> 16);
    __u16 tcp_len = (__u16)(tcph->doff * 4U);
    sum += saddr_lo + saddr_hi + daddr_lo + daddr_hi;
    sum += bpf_htons(6U);
    sum += bpf_htons(tcp_len);

    const __u16 *tp = (const __u16 *)tcph;
#if defined(__clang__)
#pragma unroll
#endif
    for (int i = 0; i < 10; i++) {
        sum += tp[i];
    }
    tcph->check = hw_xdp_csum_fold(sum);
    return XDP_TX;
}

/* =========================================================================
 * Dual-Plane Cross-View 5-Tuple Exporter
 * ========================================================================= */

static __always_inline void hw_xdp_export_crossview(const struct hw_xdp_flow_key *fkey,
                                                    __u32 pkt_len,
                                                    __u32 ifindex,
                                                    __u32 cv_epoch,
                                                    __u64 now_ns,
                                                    struct hw_xdp_stats *st) {
    struct hw_xdp_crossview_val *cv = bpf_map_lookup_elem(&hw_xdp_crossview_map, fkey);
    if (cv) {
        __sync_fetch_and_add(&cv->pkts, 1);
        __sync_fetch_and_add(&cv->bytes, pkt_len);
        cv->last_seen_ns = now_ns;
        cv->epoch = cv_epoch;
    } else {
        struct hw_xdp_crossview_val init = {
            .pkts = 1,
            .bytes = pkt_len,
            .first_seen_ns = now_ns,
            .last_seen_ns = now_ns,
            .epoch = cv_epoch,
            .ifindex = ifindex,
        };
        bpf_map_update_elem(&hw_xdp_crossview_map, fkey, &init, BPF_ANY);
    }
    if (st)
        st->crossview_exported++;
}

/* =========================================================================
 * Main XDP Program Entry Point (SEC("xdp"))
 * ========================================================================= */

SEC("xdp")
int hw_xdp_stateful_prog(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    __u32 zero = 0;
    struct hw_xdp_stats *st = bpf_map_lookup_elem(&hw_xdp_stats_map, &zero);
    struct hw_xdp_cfg *cfg = bpf_map_lookup_elem(&hw_xdp_cfg_map, &zero);
    if (st)
        st->pkts_total++;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        if (st) st->pkts_dropped++;
        return XDP_DROP;
    }

    __u16 h_proto = bpf_ntohs(eth->h_proto);
    __u32 l3_off = sizeof(*eth);

    /* Bounded 802.1Q / 802.1AD VLAN tag peel (max 2 tags) */
#if defined(__clang__)
#pragma unroll
#endif
    for (int v = 0; v < HW_XDP_MAX_VLAN_TAGS; v++) {
        if (h_proto != ETH_P_8021Q && h_proto != ETH_P_8021AD)
            break;
        const __u8 *vh = (const __u8 *)data + l3_off;
        if ((const void *)(vh + 4) > data_end) {
            if (st) st->pkts_dropped++;
            return XDP_DROP;
        }
        h_proto = ((__u16)vh[2] << 8) | vh[3];
        l3_off += 4U;
    }

    __u32 cfg_flags = cfg ? cfg->flags :
        (HW_XDP_CFG_DROP_ATOMIC_FRAG | HW_XDP_CFG_DROP_V4MAPPED_V6 | HW_XDP_CFG_ENFORCE_L2_GUARD);

    /* L2 ARP Spoof Guard */
    if (h_proto == ETH_P_ARP) {
        if (cfg_flags & HW_XDP_CFG_ENFORCE_L2_GUARD)
            return hw_xdp_check_arp(ctx, eth, (const __u8 *)data + l3_off, data_end, st);
        if (st) st->pkts_passed++;
        return XDP_PASS;
    }

    struct hw_xdp_flow_key fkey = {};
    __u32 l4_off = l3_off;
    __u32 l4_len = 0;
    __u8 l4_proto = 0;
    __u8 ttl_val = 0;
    struct iphdr *iph4 = 0;

    if (h_proto == ETH_P_IP) {
        iph4 = (struct iphdr *)((__u8 *)data + l3_off);
        if ((void *)(iph4 + 1) > data_end) {
            if (st) st->pkts_dropped++;
            return XDP_DROP;
        }
        if (iph4->version != 4 || iph4->ihl < 5 || iph4->ttl == 0) {
            if (st) st->pkts_dropped++;
            return XDP_DROP;
        }
        __u32 ihl_bytes = (__u32)iph4->ihl * 4U;
        __u32 tot_len = bpf_ntohs(iph4->tot_len);
        if (tot_len < ihl_bytes || (const void *)((const __u8 *)iph4 + ihl_bytes) > data_end) {
            if (st) st->pkts_dropped++;
            return XDP_DROP;
        }
        /* RFC 1858 tiny first fragment / offset == 1 attack drop */
        __u16 frag_off_raw = bpf_ntohs(iph4->frag_off);
        __u16 frag_off = frag_off_raw & 0x1fffU;
        __u16 mf = frag_off_raw & 0x2000U;
        if (frag_off == 1U || (frag_off == 0U && mf && (tot_len - ihl_bytes) < 20U)) {
            if (st) st->pkts_dropped++;
            return XDP_DROP;
        }
        if (frag_off > 0U) {
            /* Non-first IPv4 fragments pass to kernel/userspace reassembler */
            if (st) st->pkts_passed++;
            return XDP_PASS;
        }
        fkey.family = 2; /* AF_INET */
        fkey.proto = iph4->protocol;
        __builtin_memcpy(fkey.src_ip, &iph4->saddr, 4);
        __builtin_memcpy(fkey.dst_ip, &iph4->daddr, 4);
        l4_proto = iph4->protocol;
        l4_off = l3_off + ihl_bytes;
        l4_len = tot_len - ihl_bytes;
        ttl_val = iph4->ttl;
    } else if (h_proto == ETH_P_IPV6) {
        struct ipv6hdr *ip6h = (struct ipv6hdr *)((__u8 *)data + l3_off);
        if ((void *)(ip6h + 1) > data_end) {
            if (st) st->pkts_dropped++;
            return XDP_DROP;
        }
        if (ip6h->version != 6 || ip6h->hop_limit == 0) {
            if (st) st->pkts_dropped++;
            return XDP_DROP;
        }
        if (cfg_flags & HW_XDP_CFG_DROP_V4MAPPED_V6) {
            if (hw_xdp_is_v4mapped_v6((const __u8 *)&ip6h->saddr) ||
                hw_xdp_is_v4mapped_v6((const __u8 *)&ip6h->daddr)) {
                if (st) {
                    st->ipv6_ext_dropped++;
                    st->pkts_dropped++;
                }
                return XDP_DROP;
            }
        }
        l4_off = l3_off + sizeof(*ip6h);
        l4_proto = ip6h->nexthdr;
        __u32 ext_reason = hw_xdp_walk_ipv6_ext(data, data_end, &l4_off, &l4_proto, cfg_flags);
        if (ext_reason != HW_XDP_REASON_OK) {
            if (st) {
                st->ipv6_ext_dropped++;
                st->pkts_dropped++;
            }
            return XDP_DROP;
        }
        if (l4_proto == HW_NEXTHDR_ICMPV6 && (cfg_flags & HW_XDP_CFG_ENFORCE_L2_GUARD)) {
            int ic_act = hw_xdp_check_icmpv6_l2(ctx, eth, ip6h,
                                                (const __u8 *)data + l4_off, data_end, st);
            if (ic_act != XDP_PASS)
                return ic_act;
        }
        fkey.family = 10; /* AF_INET6 */
        fkey.proto = l4_proto;
        __builtin_memcpy(fkey.src_ip, &ip6h->saddr, 16);
        __builtin_memcpy(fkey.dst_ip, &ip6h->daddr, 16);
        __u32 total_v6 = l3_off + sizeof(*ip6h) + bpf_ntohs(ip6h->payload_len);
        if (total_v6 < l4_off) {
            if (st) st->pkts_dropped++;
            return XDP_DROP;
        }
        l4_len = total_v6 - l4_off;
        ttl_val = ip6h->hop_limit;
    } else {
        if (st) st->pkts_passed++;
        return XDP_PASS;
    }

    __u64 now_ns = bpf_ktime_get_ns();
    __u32 pkt_len = (__u32)((const __u8 *)data_end - (const __u8 *)data);

    /* L4 TCP Stateful Fast-Path + Priority-Pinned Eviction Guard + SYN-Cookie Shield */
    if (l4_proto == HW_NEXTHDR_TCP) {
        struct tcphdr *tcph = (struct tcphdr *)((__u8 *)data + l4_off);
        if ((void *)(tcph + 1) > data_end) {
            if (st) {
                st->tcp_bad_dropped++;
                st->pkts_dropped++;
            }
            return XDP_DROP;
        }
        __u32 tcp_reason = hw_xdp_validate_tcp(tcph, data_end, l4_len);
        if (tcp_reason != HW_XDP_REASON_OK) {
            if (st) {
                st->tcp_bad_dropped++;
                st->pkts_dropped++;
            }
            return XDP_DROP;
        }

        fkey.sport = bpf_ntohs(tcph->source);
        fkey.dport = bpf_ntohs(tcph->dest);
        __u8 flags = ((const __u8 *)tcph)[13] & 0x3fU;

        /* Export to Dual-Plane Cross-View map */
        hw_xdp_export_crossview(&fkey, pkt_len, ctx->ingress_ifindex,
                                cfg ? cfg->crossview_epoch : 0U, now_ns, st);

        /* 1. Check Priority-Pinned Tier >= 2 Guard Map first (immune to LRU flood eviction) */
        struct hw_xdp_flow_entry *pinned = bpf_map_lookup_elem(&hw_xdp_pinned_map, &fkey);
        if (pinned) {
            __sync_fetch_and_add(&pinned->pkts_in, 1);
            __sync_fetch_and_add(&pinned->bytes_in, pkt_len);
            pinned->last_seen_ns = now_ns;
            if (st) {
                st->pinned_hits++;
                st->pkts_passed++;
            }
            return XDP_PASS;
        }

        /* 2. Fast-Path LRU Per-CPU Flow Lookup */
        struct hw_xdp_flow_entry *flow = bpf_map_lookup_elem(&hw_xdp_flow_lru, &fkey);
        if (flow) {
            flow->pkts_in++;
            flow->bytes_in += pkt_len;
            flow->last_seen_ns = now_ns;
            flow->last_seq = bpf_ntohl(tcph->seq);
            flow->last_ack = bpf_ntohl(tcph->ack_seq);
            if (flow->tcp_state == HW_XDP_TCP_SYN_RECV && (flags & HW_TCP_ACK)) {
                flow->tcp_state = HW_XDP_TCP_ESTABLISHED;
                flow->prio_tier = HW_XDP_PRIO_ESTABLISHED;
                flow->pinned = 1;
                /* Promote established flow into priority-pinned eviction guard map */
                bpf_map_update_elem(&hw_xdp_pinned_map, &fkey, flow, BPF_ANY);
            }
            if (st) st->pkts_passed++;
            return XDP_PASS;
        }

        /* 3. New TCP Flow / Stateless SipHash-2-4 SYN-Cookie Shield */
        __u32 syn_thresh = (cfg && cfg->syn_pressure_thresh) ? cfg->syn_pressure_thresh : 4096U;
        int flood_mode = (cfg_flags & HW_XDP_CFG_FORCE_SYNCOOKIE) ||
                         (st && st->syn_unverified_approx >= syn_thresh);
        __u32 time_bucket = (__u32)(now_ns >> 36); /* ~68.7s bucket window */

        if (flags == HW_TCP_SYN) {
            if (flood_mode && cfg) {
                /* ZERO flow slots allocated under SYN flood */
                __u32 cookie_seq = hw_xdp_compute_syncookie(cfg, &fkey, time_bucket, 2U);
                if (st) st->syncookies_issued++;
                if (iph4 && iph4->ihl == 5)
                    return hw_xdp_tx_syncookie_v4(eth, iph4, tcph, cookie_seq, data_end);
                /* Non-5-IHL IPv4 or IPv6 fallback: drop unverified flood SYN cleanly */
                if (st) st->pkts_dropped++;
                return XDP_DROP;
            }
            /* Normal mode: allocate tier-0 SYN_UNVERIFIED slot in LRU */
            struct hw_xdp_flow_entry nf = {};
            nf.flow_hash = cfg ? hw_xdp_siphash24_40b(cfg->sip_k0, cfg->sip_k1, &fkey) : 0ULL;
            nf.last_seen_ns = now_ns;
            nf.pkts_in = 1;
            nf.bytes_in = pkt_len;
            nf.last_seq = bpf_ntohl(tcph->seq);
            nf.tcp_state = HW_XDP_TCP_SYN_RECV;
            nf.prio_tier = HW_XDP_PRIO_SYN_UNVERIFIED;
            nf.ttl_baseline = ttl_val;
            bpf_map_update_elem(&hw_xdp_flow_lru, &fkey, &nf, BPF_ANY);
            if (st) {
                st->syn_unverified_approx++;
                st->pkts_passed++;
            }
            return XDP_PASS;
        }

        /* Pure ACK on unseen flow during flood: verify stateless SYN-cookie */
        if (flood_mode && cfg && (flags & HW_TCP_ACK) && !(flags & (HW_TCP_SYN | HW_TCP_RST))) {
            __u32 cookie_candidate = bpf_ntohl(tcph->ack_seq) - 1U;
            if (hw_xdp_verify_syncookie(cfg, &fkey, cookie_candidate, time_bucket)) {
                struct hw_xdp_flow_entry promoted = {};
                promoted.flow_hash = hw_xdp_siphash24_40b(cfg->sip_k0, cfg->sip_k1, &fkey);
                promoted.last_seen_ns = now_ns;
                promoted.pkts_in = 1;
                promoted.bytes_in = pkt_len;
                promoted.last_seq = bpf_ntohl(tcph->seq);
                promoted.last_ack = bpf_ntohl(tcph->ack_seq);
                promoted.tcp_state = HW_XDP_TCP_ESTABLISHED;
                promoted.prio_tier = HW_XDP_PRIO_ESTABLISHED;
                promoted.pinned = 1;
                promoted.syn_cookie_promoted = 1;
                promoted.ttl_baseline = ttl_val;
                bpf_map_update_elem(&hw_xdp_flow_lru, &fkey, &promoted, BPF_ANY);
                bpf_map_update_elem(&hw_xdp_pinned_map, &fkey, &promoted, BPF_ANY);
                if (st) {
                    st->syncookies_validated++;
                    st->pkts_passed++;
                }
                return XDP_PASS;
            }
            if (st) {
                st->syncookies_rejected++;
                st->pkts_dropped++;
            }
            return XDP_DROP;
        }

        if (st) st->pkts_passed++;
        return XDP_PASS;
    }

    /* L4 UDP Fast-Path Validation & Cross-View Export */
    if (l4_proto == HW_NEXTHDR_UDP) {
        struct udphdr *udph = (struct udphdr *)((__u8 *)data + l4_off);
        if ((void *)(udph + 1) > data_end) {
            if (st) st->pkts_dropped++;
            return XDP_DROP;
        }
        __u16 ulen = bpf_ntohs(udph->len);
        if (ulen < 8U || ulen > l4_len || udph->source == 0 || udph->dest == 0) {
            if (st) st->pkts_dropped++;
            return XDP_DROP;
        }
        fkey.sport = bpf_ntohs(udph->source);
        fkey.dport = bpf_ntohs(udph->dest);
        hw_xdp_export_crossview(&fkey, pkt_len, ctx->ingress_ifindex,
                                cfg ? cfg->crossview_epoch : 0U, now_ns, st);
        if (st) st->pkts_passed++;
        return XDP_PASS;
    }

    if (st) st->pkts_passed++;
    return XDP_PASS;
}

#ifndef HW_BPF_SHIM
char LICENSE[] SEC("license") = "GPL";
#endif
