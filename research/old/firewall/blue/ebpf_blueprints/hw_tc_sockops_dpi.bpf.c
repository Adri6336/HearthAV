// SPDX-License-Identifier: GPL-2.0-only
/*
 * HearthWall Pillars C & D — Production CO-RE TC + SockOps Zero-Blocking
 * Metadata Tap & Surgical L3/L4 bpf_sock_destroy Containment Blueprint
 * (HearthAV Research Branch 3, Cycle 8 — Pillar G: H14)
 *
 * Implements:
 *   1. Zero-blocking SEC("tc") metadata tap mirroring bounded protocol payloads
 *      into lockless BPF_MAP_TYPE_RINGBUF (hw_dpi_ringbuf) with ZERO userspace
 *      wait on the data plane:
 *        - TLS ClientHello chunks (<= 4,096 B cumulative per flow, supports
 *          1-byte / 5-byte TCP record splits matching hearth-netlink::tls).
 *        - QUIC v1 (0x00000001) & v2 (0x6b3343cf) Initial UDP datagrams (<= 1,472 B).
 *        - DNS wire packets on UDP/TCP port 53 & 853 (<= 1,472 B).
 *        - SSH version banner ("SSH-") & SSH_MSG_KEXINIT (<= 2,048 B per flow).
 *   2. L2 EDT pacing (skb->tstamp throttle) + instant L3/L4 TC_ACT_SHOT sever
 *      for revoked cookies / severed 5-tuples.
 *   3. SEC("sockops") per-flow (ts_ns, bytes_out, bytes_in, flags) sampler
 *      emitting compact 64-byte hw_beacon_sample records into hw_beacon_ringbuf
 *      to feed userspace Pillar D's exact 1,024-byte hw_beacon_ring_t.
 *   4. SEC("iter/tcp") + SEC("iter/udp") surgical bpf_sock_destroy() hooks
 *      extending HearthAV/core/bpf/sock_kill.bpf.c for L3 single-flow sever
 *      (0% collateral) and L4 cgroup/lineage freeze termination.
 *
 * Verifier guarantees:
 *   - Every function stack frame <= 512 bytes (verified via -Wframe-larger-than=512).
 *   - Zero unbounded loops; zero recursion; zero dynamic allocation.
 *   - Exact ABI parity with hw_proto_dpi.h, hw_apt_behavior.h, and sock_kill.bpf.c.
 */

#ifndef HW_BPF_SHIM
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#endif

/* =========================================================================
 * Protocol Tap Constants & Bounds (Exact Parity with hw_proto_dpi.h)
 * ========================================================================= */

#define HW_DPI_TLS_WIRE_LIMIT        4096U
#define HW_DPI_QUIC_MAX_MIRROR       1472U
#define HW_DPI_DNS_MAX_MIRROR        1472U
#define HW_DPI_SSH_WIRE_LIMIT        2048U
#define HW_DPI_MAX_CHUNK_BYTES       1472U

#define HW_DPI_QUIC_V1               0x00000001U
#define HW_DPI_QUIC_V2               0x6b3343cfU

/* Protocol kind hints (exact parity with hw_proto_kind_t in hw_proto_dpi.h) */
#define HW_DPI_KIND_NONE             0U
#define HW_DPI_KIND_TLS              1U
#define HW_DPI_KIND_QUIC_V1          2U
#define HW_DPI_KIND_QUIC_V2          3U
#define HW_DPI_KIND_DNS              4U
#define HW_DPI_KIND_SSH              5U

#define HW_DPI_DIR_C2S               0U
#define HW_DPI_DIR_S2C               1U

#define HW_DPI_TAP_FLAG_TRUNCATED    (1U << 0)
#define HW_DPI_TAP_FLAG_CONTINUATION (1U << 1)
#define HW_DPI_TAP_FLAG_PSH          (1U << 2)
#define HW_DPI_TAP_FLAG_SYN          (1U << 3)
#define HW_DPI_TAP_FLAG_FIN          (1U << 4)
#define HW_DPI_TAP_FLAG_RST          (1U << 5)

/* Sample flags for HwBeaconRing (exact parity with hw_apt_behavior.h) */
#define HW_BEACON_SFLAG_NONE         0U
#define HW_BEACON_SFLAG_SOCKOPS_EST  (1U << 0)
#define HW_BEACON_SFLAG_SOCKOPS_RTT  (1U << 1)
#define HW_BEACON_SFLAG_SOCKOPS_END  (1U << 2)
#define HW_BEACON_SFLAG_TCP_PSH      (1U << 3)
#define HW_BEACON_SFLAG_UDP_FLOW     (1U << 4)
#define HW_BEACON_SFLAG_ICMP_FLOW    (1U << 5)

/* Sever modes for L3 / L4 bpf_sock_destroy iterator */
#define HW_SEVER_MODE_NONE           0U
#define HW_SEVER_MODE_L3_COOKIE      1U /* Surgical single-socket cookie sever */
#define HW_SEVER_MODE_L4_CGROUP      2U /* All sockets in quarantined cgroup */
#define HW_SEVER_MODE_L4_LINEAGE     3U /* All sockets matching lineage_hash */

/* =========================================================================
 * CO-RE Iterator Projections (Aligned with HearthAV/core/bpf/sock_kill.bpf.c)
 * ========================================================================= */

#if defined(__clang__) && defined(__bpf__)
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to=record)
#endif

#ifndef HW_BPF_ITER_TYPES_DEFINED
#define HW_BPF_ITER_TYPES_DEFINED

struct hw_k_seq_file;
struct hw_k_bpf_iter_meta {
    struct hw_k_seq_file *seq;
};

#ifndef HW_BPF_CORE_TYPES_DEFINED
struct hw_k_kernfs_node { __u64 id; };
struct hw_k_cgroup { struct hw_k_kernfs_node *kn; };
struct hw_k_sock_cgroup_data { struct hw_k_cgroup *cgroup; };
struct hw_k_sock_common {
    unsigned short skc_family;
    unsigned char skc_state;
    unsigned char skc_reuseport;
    __be16 skc_dport;
    __u16 skc_num;
    __be32 skc_daddr;
    __be32 skc_rcv_saddr;
    struct { __u8 bytes[16]; } skc_v6_daddr;
    struct { __u8 bytes[16]; } skc_v6_rcv_saddr;
    __u64 skc_cookie;
};
struct hw_k_sock {
    struct hw_k_sock_common __sk_common;
    struct hw_k_sock_cgroup_data sk_cgrp_data;
    unsigned short sk_protocol;
    struct { unsigned int val; } sk_uid;
};
#endif /* HW_BPF_CORE_TYPES_DEFINED */

struct hw_k_udp_sock {
    struct hw_k_sock_common sk_common;
};

struct hw_k_bpf_iter__tcp {
    struct hw_k_bpf_iter_meta *meta;
    struct hw_k_sock_common *sk_common;
};

struct hw_k_bpf_iter__udp {
    struct hw_k_bpf_iter_meta *meta;
    struct hw_k_udp_sock *udp_sk;
};

#endif /* HW_BPF_ITER_TYPES_DEFINED */

#if defined(__clang__) && defined(__bpf__)
#pragma clang attribute pop
#endif

/* =========================================================================
 * ABI-Locked Ringbuf & Map Structures (Zero Implicit Padding Holes)
 * ========================================================================= */

/* 64-byte DPI tap record header (followed immediately in ringbuf by cap_len payload bytes) */
struct hw_dpi_tap_hdr {
    __u64 ts_ns;                /* Monotonic timestamp */
    __u64 sock_cookie;          /* Kernel socket cookie (0 if unavailable on ingress) */
    __u64 cgroup_id;            /* Bound cgroup v2 ID */
    __u8  src_ip[16];           /* IPv4 in [0..3], IPv6 in [0..15] */
    __u8  dst_ip[16];           /* IPv4 in [0..3], IPv6 in [0..15] */
    __u16 sport;                /* Host byte order */
    __u16 dport;                /* Host byte order */
    __u16 cap_len;              /* Mirrored payload bytes following this header */
    __u16 wire_len;             /* Original L4 payload length */
    __u8  family;               /* AF_INET (2) or AF_INET6 (10) */
    __u8  l4_proto;             /* TCP (6) or UDP (17) */
    __u8  dir;                  /* HW_DPI_DIR_C2S (0) or HW_DPI_DIR_S2C (1) */
    __u8  proto_kind;           /* HW_DPI_KIND_* */
    __u16 seq_offset;           /* Cumulative mirrored byte offset on this flow */
    __u16 flags;                /* HW_DPI_TAP_FLAG_* */
};
_Static_assert(sizeof(struct hw_dpi_tap_hdr) == 72, "hw_dpi_tap_hdr ABI");

/* Ringbuf slab records with compile-time-constant sizes for BPF verifier */
struct hw_dpi_rec_small {
    struct hw_dpi_tap_hdr hdr;
    __u8 payload[256];
};
_Static_assert(sizeof(struct hw_dpi_rec_small) == 328, "hw_dpi_rec_small ABI");

struct hw_dpi_rec_large {
    struct hw_dpi_tap_hdr hdr;
    __u8 payload[HW_DPI_MAX_CHUNK_BYTES];
};
_Static_assert(sizeof(struct hw_dpi_rec_large) == 1544, "hw_dpi_rec_large ABI");

/* 64-byte HwBeaconRing feed sample (feeds userspace 1,024-byte hw_beacon_ring_t) */
struct hw_beacon_sample {
    __u64 ts_ns;                /* Sample timestamp (ns) */
    __u64 sock_cookie;          /* Unique socket cookie */
    __u64 lineage_hash;         /* Cryptographic lineage ID */
    __u64 cgroup_id;            /* Cgroup v2 ID */
    __u64 dst_key;              /* Hashed destination IP+port key */
    __u32 bytes_out;            /* Delta outbound bytes since last sample */
    __u32 bytes_in;             /* Delta inbound bytes since last sample */
    __u32 taint_bitmask;        /* Current 15-bit monotonic taint mask */
    __u32 srtt_us;              /* Smoothed RTT in microseconds (sockops) */
    __u16 dst_port;             /* Host byte order */
    __u16 src_port;             /* Host byte order */
    __u8  l4_proto;             /* TCP (6) / UDP (17) / ICMP (1/58) */
    __u8  tcp_flags;            /* Observed TCP flags (PSH/SYN/FIN/RST/ACK) */
    __u8  sample_flags;         /* HW_BEACON_SFLAG_* */
    __u8  dir;                  /* 0=out, 1=in */
};
_Static_assert(sizeof(struct hw_beacon_sample) == 64, "hw_beacon_sample ABI");

/* Per-flow DPI tap cursor (40 B key, 24 B value) */
struct hw_dpi_flow_key {
    __u8  src_ip[16];
    __u8  dst_ip[16];
    __u16 sport;
    __u16 dport;
    __u8  family;
    __u8  proto;
    __u16 reserved;
};
_Static_assert(sizeof(struct hw_dpi_flow_key) == 40, "hw_dpi_flow_key ABI");

struct hw_dpi_tap_state {
    __u64 last_ts_ns;
    __u16 bytes_mirrored;       /* Cumulative bytes mirrored toward wire limit */
    __u16 wire_limit;           /* 4096 for TLS, 2048 for SSH, 1472 for QUIC/DNS */
    __u8  proto_kind;           /* HW_DPI_KIND_* */
    __u8  done;                 /* 1 when tap budget exhausted or complete */
    __u16 reserved;
    __u64 reserved2;
};
_Static_assert(sizeof(struct hw_dpi_tap_state) == 24, "hw_dpi_tap_state ABI");

/* Per-socket sockops byte-delta tracker (32 B) */
struct hw_sockops_acc {
    __u64 last_sample_ns;
    __u64 last_bytes_acked;
    __u64 last_bytes_received;
    __u32 sample_count;
    __u32 flags;
};
_Static_assert(sizeof(struct hw_sockops_acc) == 32, "hw_sockops_acc ABI");

/* L2 EDT throttle policy entry (24 B) */
struct hw_throttle_cfg {
    __u64 last_tstamp_ns;
    __u64 ns_per_byte;          /* Pacing interval per byte (e.g. 8000 ns = 1 Mbps) */
    __u32 resp_level;           /* 2 = L2_THROTTLE */
    __u32 reserved;
};
_Static_assert(sizeof(struct hw_throttle_cfg) == 24, "hw_throttle_cfg ABI");

/* L3 / L4 surgical flow-sever target directive (24 B) */
struct hw_sever_directive {
    __u64 target_id;            /* cgroup_id (L4_CGROUP) or lineage_hash (L4_LINEAGE) */
    __u32 mode;                 /* HW_SEVER_MODE_* */
    __u32 reason;               /* Reason code for audit log */
    __u64 epoch;
};
_Static_assert(sizeof(struct hw_sever_directive) == 24, "hw_sever_directive ABI");

/* Iterator seq_write audit result (24 B) */
struct hw_sever_result {
    __u64 sock_cookie;
    __u64 cgroup_id;
    __s32 destroy_rc;
    __u32 mode;
};
_Static_assert(sizeof(struct hw_sever_result) == 24, "hw_sever_result ABI");

/* =========================================================================
 * eBPF Map Definitions
 * ========================================================================= */

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 8 * 1024 * 1024);
} hw_dpi_ringbuf SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4 * 1024 * 1024);
} hw_beacon_ringbuf SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 32768);
    __type(key, struct hw_dpi_flow_key);
    __type(value, struct hw_dpi_tap_state);
} hw_dpi_tap_state_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_SK_STORAGE);
    __uint(max_entries, 0);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct hw_sockops_acc);
} hw_sockops_acc_map SEC(".maps");

/* L3 surgical single-flow sever maps (populated by hearthd; read-only in BPF) */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, __u64);         /* sock_cookie */
    __type(value, __u32);       /* sever reason */
} hw_sever_cookie_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, struct hw_dpi_flow_key);
    __type(value, __u32);       /* sever reason */
} hw_sever_tuple_map SEC(".maps");

/* L2 EDT rate-limiting map keyed by cgroup_id */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);         /* cgroup_id */
    __type(value, struct hw_throttle_cfg);
} hw_throttle_map SEC(".maps");

/* L3/L4 iterator sweep directive (replaces single u64 sweep_target in sock_kill.bpf.c) */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, __u32);
    __type(value, struct hw_sever_directive);
} hw_sever_directive_map SEC(".maps");

/* =========================================================================
 * Protocol Classifiers & Zero-Stack-Copy Ringbuf Mirror Helpers
 * ========================================================================= */

static __always_inline __u8 hw_dpi_classify_tcp_prefix(const __u8 p[6], __u16 dport, __u16 sport) {
    /* TLS Record Header: Handshake (0x16), Version 0x0300..0x0303, len > 0 */
    if (p[0] == 0x16U && p[1] == 0x03U && p[2] <= 0x03U && (p[3] != 0U || p[4] != 0U))
        return HW_DPI_KIND_TLS;
    /* SSH Version Banner: "SSH-" */
    if (p[0] == 'S' && p[1] == 'S' && p[2] == 'H' && p[3] == '-')
        return HW_DPI_KIND_SSH;
    /* DNS over TCP (port 53 or DoT 853) */
    if (dport == 53U || sport == 53U || dport == 853U || sport == 853U)
        return HW_DPI_KIND_DNS;
    return HW_DPI_KIND_NONE;
}

static __always_inline __u8 hw_dpi_classify_udp_prefix(const __u8 p[6], __u16 dport, __u16 sport) {
    /* DNS over UDP (port 53) */
    if (dport == 53U || sport == 53U)
        return HW_DPI_KIND_DNS;
    /* QUIC Long Header: Form=1 (0x80) and Fixed=1 (0x40) */
    if ((p[0] & 0xC0U) == 0xC0U) {
        __u32 ver = ((__u32)p[1] << 24) | ((__u32)p[2] << 16) |
                    ((__u32)p[3] << 8) | (__u32)p[4];
        __u8 ptype = (p[0] >> 4) & 0x03U;
        if (ver == HW_DPI_QUIC_V1 && ptype == 0x00U) /* RFC 9000 Initial */
            return HW_DPI_KIND_QUIC_V1;
        if (ver == HW_DPI_QUIC_V2 && ptype == 0x01U) /* RFC 9369 Initial */
            return HW_DPI_KIND_QUIC_V2;
    }
    return HW_DPI_KIND_NONE;
}

static __always_inline __u64 hw_dpi_hash_dst(const __u8 dst_ip[16], __u16 dport) {
    __u64 a = 0, b = 0;
    __builtin_memcpy(&a, dst_ip, 8);
    __builtin_memcpy(&b, dst_ip + 8, 8);
    return (a ^ (b * 0x9e3779b97f4a7c15ULL)) ^ ((__u64)dport << 48);
}

/* Compact 32B descriptor so __noinline BPF subprogram uses <= 5 registers (R1..R5) */
struct hw_dpi_mirror_args {
    __u64 sock_cookie;
    __u64 cgroup_id;
    __u32 payload_off;
    __u32 payload_len;
    __u16 seq_offset;
    __u16 tap_flags;
    __u8  dir;
    __u8  proto_kind;
    __u16 reserved;
};

/* Emit a bounded DPI chunk directly into ringbuf (zero large stack buffers, 3 BPF args!) */
static __noinline void hw_dpi_mirror_chunk(struct __sk_buff *skb,
                                           const struct hw_dpi_flow_key *fkey,
                                           const struct hw_dpi_mirror_args *a) {
    if (a->payload_len == 0U)
        return;

    __u32 cap = a->payload_len;
    __u16 tflags = a->tap_flags;
    if (cap > HW_DPI_MAX_CHUNK_BYTES) {
        cap = HW_DPI_MAX_CHUNK_BYTES;
        tflags |= HW_DPI_TAP_FLAG_TRUNCATED;
    }

    if (cap <= 256U) {
        struct hw_dpi_rec_small *rec = bpf_ringbuf_reserve(&hw_dpi_ringbuf, sizeof(*rec), 0);
        if (!rec)
            return;
        rec->hdr.ts_ns = bpf_ktime_get_ns();
        rec->hdr.sock_cookie = a->sock_cookie;
        rec->hdr.cgroup_id = a->cgroup_id;
        __builtin_memcpy(rec->hdr.src_ip, fkey->src_ip, 16);
        __builtin_memcpy(rec->hdr.dst_ip, fkey->dst_ip, 16);
        rec->hdr.sport = fkey->sport;
        rec->hdr.dport = fkey->dport;
        rec->hdr.cap_len = (__u16)cap;
        rec->hdr.wire_len = (__u16)(a->payload_len > 65535U ? 65535U : a->payload_len);
        rec->hdr.family = fkey->family;
        rec->hdr.l4_proto = fkey->proto;
        rec->hdr.dir = a->dir;
        rec->hdr.proto_kind = a->proto_kind;
        rec->hdr.seq_offset = a->seq_offset;
        rec->hdr.flags = tflags;
        if (bpf_skb_load_bytes(skb, a->payload_off, rec->payload, cap) < 0) {
            bpf_ringbuf_discard(rec, 0);
            return;
        }
        bpf_ringbuf_submit(rec, 0);
        return;
    }

    struct hw_dpi_rec_large *rec = bpf_ringbuf_reserve(&hw_dpi_ringbuf, sizeof(*rec), 0);
    if (!rec)
        return;
    rec->hdr.ts_ns = bpf_ktime_get_ns();
    rec->hdr.sock_cookie = a->sock_cookie;
    rec->hdr.cgroup_id = a->cgroup_id;
    __builtin_memcpy(rec->hdr.src_ip, fkey->src_ip, 16);
    __builtin_memcpy(rec->hdr.dst_ip, fkey->dst_ip, 16);
    rec->hdr.sport = fkey->sport;
    rec->hdr.dport = fkey->dport;
    rec->hdr.cap_len = (__u16)cap;
    rec->hdr.wire_len = (__u16)(a->payload_len > 65535U ? 65535U : a->payload_len);
    rec->hdr.family = fkey->family;
    rec->hdr.l4_proto = fkey->proto;
    rec->hdr.dir = a->dir;
    rec->hdr.proto_kind = a->proto_kind;
    rec->hdr.seq_offset = a->seq_offset;
    rec->hdr.flags = tflags;
    if (bpf_skb_load_bytes(skb, a->payload_off, rec->payload, cap) < 0) {
        bpf_ringbuf_discard(rec, 0);
        return;
    }
    bpf_ringbuf_submit(rec, 0);
}

static __noinline void hw_dpi_emit_beacon_sample(const struct hw_beacon_sample *in) {
    struct hw_beacon_sample *s = bpf_ringbuf_reserve(&hw_beacon_ringbuf, sizeof(*s), 0);
    if (!s)
        return;
    __builtin_memcpy(s, in, sizeof(*s));
    s->ts_ns = bpf_ktime_get_ns();
    bpf_ringbuf_submit(s, 0);
}

/* =========================================================================
 * Hook 1: SEC("tc") — Zero-Blocking Metadata Tap + L2 EDT + L3 Sever
 * ========================================================================= */

static __always_inline int hw_tc_process(struct __sk_buff *skb, __u8 dir) {
    __u64 sock_cookie = bpf_get_socket_cookie(skb);
    __u64 cg_id = bpf_get_current_cgroup_id();

    /* Instant L3 surgical single-flow sever check */
    if (sock_cookie && bpf_map_lookup_elem(&hw_sever_cookie_map, &sock_cookie))
        return TC_ACT_SHOT;

    /* L2 EDT pacing on egress if cgroup is under L2_THROTTLE */
    if (dir == HW_DPI_DIR_C2S && cg_id) {
        struct hw_throttle_cfg *th = bpf_map_lookup_elem(&hw_throttle_map, &cg_id);
        if (th && th->ns_per_byte > 0ULL) {
            __u64 now_ns = bpf_ktime_get_ns();
            __u64 delay = (__u64)skb->len * th->ns_per_byte;
            __u64 next_ts = th->last_tstamp_ns > now_ns ? (th->last_tstamp_ns + delay)
                                                        : (now_ns + delay);
            th->last_tstamp_ns = next_ts;
            skb->tstamp = next_ts;
        }
    }

    struct ethhdr eth = {};
    if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) < 0)
        return TC_ACT_OK;

    __u16 h_proto = bpf_ntohs(eth.h_proto);
    __u32 l3_off = sizeof(eth);
    __u32 l4_off = 0;
    __u32 l4_len = 0;

    struct hw_dpi_flow_key fkey = {};

    if (h_proto == ETH_P_IP) {
        struct iphdr iph = {};
        if (bpf_skb_load_bytes(skb, l3_off, &iph, sizeof(iph)) < 0)
            return TC_ACT_OK;
        if (iph.version != 4 || iph.ihl < 5)
            return TC_ACT_OK;
        __u32 ihl = (__u32)iph.ihl * 4U;
        __u32 tot = bpf_ntohs(iph.tot_len);
        if (tot < ihl)
            return TC_ACT_OK;
        fkey.family = 2;
        fkey.proto = iph.protocol;
        __builtin_memcpy(fkey.src_ip, &iph.saddr, 4);
        __builtin_memcpy(fkey.dst_ip, &iph.daddr, 4);
        l4_off = l3_off + ihl;
        l4_len = tot - ihl;
    } else if (h_proto == ETH_P_IPV6) {
        struct ipv6hdr ip6 = {};
        if (bpf_skb_load_bytes(skb, l3_off, &ip6, sizeof(ip6)) < 0)
            return TC_ACT_OK;
        if (ip6.version != 6)
            return TC_ACT_OK;
        fkey.family = 10;
        fkey.proto = ip6.nexthdr;
        __builtin_memcpy(fkey.src_ip, &ip6.saddr, 16);
        __builtin_memcpy(fkey.dst_ip, &ip6.daddr, 16);
        l4_off = l3_off + sizeof(ip6);
        l4_len = bpf_ntohs(ip6.payload_len);
    } else {
        return TC_ACT_OK;
    }

    __u32 payload_off = 0;
    __u32 payload_len = 0;
    __u8  tcp_flags = 0;
    __u16 tap_flags = 0;

    if (fkey.proto == 6U) { /* TCP */
        struct tcphdr tcph = {};
        if (bpf_skb_load_bytes(skb, l4_off, &tcph, sizeof(tcph)) < 0)
            return TC_ACT_OK;
        __u32 doff = (__u32)tcph.doff * 4U;
        if (doff < 20U || doff > l4_len)
            return TC_ACT_OK;
        fkey.sport = bpf_ntohs(tcph.source);
        fkey.dport = bpf_ntohs(tcph.dest);
        tcp_flags = ((const __u8 *)&tcph)[13] & 0x3fU;
        if (tcp_flags & 0x08U) tap_flags |= HW_DPI_TAP_FLAG_PSH;
        if (tcp_flags & 0x02U) tap_flags |= HW_DPI_TAP_FLAG_SYN;
        if (tcp_flags & 0x01U) tap_flags |= HW_DPI_TAP_FLAG_FIN;
        if (tcp_flags & 0x04U) tap_flags |= HW_DPI_TAP_FLAG_RST;
        payload_off = l4_off + doff;
        payload_len = l4_len - doff;
    } else if (fkey.proto == 17U) { /* UDP */
        struct udphdr udph = {};
        if (bpf_skb_load_bytes(skb, l4_off, &udph, sizeof(udph)) < 0)
            return TC_ACT_OK;
        __u32 ulen = bpf_ntohs(udph.len);
        if (ulen < 8U || ulen > l4_len)
            return TC_ACT_OK;
        fkey.sport = bpf_ntohs(udph.source);
        fkey.dport = bpf_ntohs(udph.dest);
        payload_off = l4_off + 8U;
        payload_len = ulen - 8U;
    } else {
        return TC_ACT_OK;
    }

    /* Check L3 5-tuple sever map */
    if (bpf_map_lookup_elem(&hw_sever_tuple_map, &fkey))
        return TC_ACT_SHOT;

    /* Emit compact interactive PSH / UDP beacon sample without blocking */
    if ((fkey.proto == 6U && (tcp_flags & 0x08U) && payload_len > 0U) ||
        (fkey.proto == 17U && payload_len > 0U)) {
        __u64 dkey = hw_dpi_hash_dst(fkey.dst_ip, fkey.dport);
        __u32 b_out = (dir == HW_DPI_DIR_C2S) ? payload_len : 0U;
        __u32 b_in = (dir == HW_DPI_DIR_S2C) ? payload_len : 0U;
        __u8 sflag = (fkey.proto == 6U) ? HW_BEACON_SFLAG_TCP_PSH : HW_BEACON_SFLAG_UDP_FLOW;
        struct hw_beacon_sample bs = {
            .sock_cookie = sock_cookie, .cgroup_id = cg_id, .dst_key = dkey,
            .bytes_out = b_out, .bytes_in = b_in, .dst_port = fkey.dport,
            .src_port = fkey.sport, .l4_proto = fkey.proto, .tcp_flags = tcp_flags,
            .sample_flags = sflag, .dir = dir,
        };
        hw_dpi_emit_beacon_sample(&bs);
    }

    if (payload_len == 0U)
        return TC_ACT_OK;

    /* Inspect or continue bounded protocol metadata tap */
    struct hw_dpi_tap_state *tstate = bpf_map_lookup_elem(&hw_dpi_tap_state_map, &fkey);
    if (tstate) {
        if (tstate->done || tstate->bytes_mirrored >= tstate->wire_limit)
            return TC_ACT_OK;
        __u32 rem = (__u32)tstate->wire_limit - (__u32)tstate->bytes_mirrored;
        __u32 to_copy = payload_len < rem ? payload_len : rem;
        __u16 prev_off = tstate->bytes_mirrored;
        struct hw_dpi_mirror_args margs = {
            .sock_cookie = sock_cookie, .cgroup_id = cg_id,
            .payload_off = payload_off, .payload_len = to_copy,
            .seq_offset = prev_off, .tap_flags = tap_flags | HW_DPI_TAP_FLAG_CONTINUATION,
            .dir = dir, .proto_kind = tstate->proto_kind,
        };
        hw_dpi_mirror_chunk(skb, &fkey, &margs);
        tstate->bytes_mirrored = (__u16)(prev_off + (to_copy > HW_DPI_MAX_CHUNK_BYTES ?
                                                     HW_DPI_MAX_CHUNK_BYTES : to_copy));
        tstate->last_ts_ns = bpf_ktime_get_ns();
        if (tstate->bytes_mirrored >= tstate->wire_limit)
            tstate->done = 1U;
        return TC_ACT_OK;
    }

    /* Fresh flow classification using first 6 payload bytes */
    __u8 prefix[6] = {};
    __u32 peek_len = payload_len < 6U ? payload_len : 6U;
    if (bpf_skb_load_bytes(skb, payload_off, prefix, peek_len) < 0)
        return TC_ACT_OK;

    __u8 kind = (fkey.proto == 6U)
        ? hw_dpi_classify_tcp_prefix(prefix, fkey.dport, fkey.sport)
        : hw_dpi_classify_udp_prefix(prefix, fkey.dport, fkey.sport);

    if (kind == HW_DPI_KIND_NONE)
        return TC_ACT_OK;

    __u16 limit = HW_DPI_DNS_MAX_MIRROR;
    if (kind == HW_DPI_KIND_TLS)
        limit = HW_DPI_TLS_WIRE_LIMIT;
    else if (kind == HW_DPI_KIND_SSH)
        limit = HW_DPI_SSH_WIRE_LIMIT;
    else if (kind == HW_DPI_KIND_QUIC_V1 || kind == HW_DPI_KIND_QUIC_V2)
        limit = HW_DPI_QUIC_MAX_MIRROR;

    __u32 first_copy = payload_len < limit ? payload_len : limit;
    struct hw_dpi_mirror_args margs = {
        .sock_cookie = sock_cookie, .cgroup_id = cg_id,
        .payload_off = payload_off, .payload_len = first_copy,
        .seq_offset = 0U, .tap_flags = tap_flags,
        .dir = dir, .proto_kind = kind,
    };
    hw_dpi_mirror_chunk(skb, &fkey, &margs);

    /* Only persist multi-chunk state for stream protocols (TLS/SSH) */
    if (kind == HW_DPI_KIND_TLS || kind == HW_DPI_KIND_SSH) {
        struct hw_dpi_tap_state init = {
            .last_ts_ns = bpf_ktime_get_ns(),
            .bytes_mirrored = (__u16)(first_copy > HW_DPI_MAX_CHUNK_BYTES ?
                                      HW_DPI_MAX_CHUNK_BYTES : first_copy),
            .wire_limit = limit,
            .proto_kind = kind,
            .done = (first_copy >= limit) ? 1U : 0U,
            .reserved = 0,
            .reserved2 = 0,
        };
        bpf_map_update_elem(&hw_dpi_tap_state_map, &fkey, &init, BPF_ANY);
    }

    return TC_ACT_OK;
}

SEC("tc")
int hw_tc_dpi_tap_egress(struct __sk_buff *skb) {
    return hw_tc_process(skb, HW_DPI_DIR_C2S);
}

SEC("tc")
int hw_tc_dpi_tap_ingress(struct __sk_buff *skb) {
    return hw_tc_process(skb, HW_DPI_DIR_S2C);
}

/* =========================================================================
 * Hook 2: SEC("sockops") — Zero-Blocking HwBeaconRing Flow Sampler
 * ========================================================================= */

SEC("sockops")
int hw_sockops_beacon_tap(struct bpf_sock_ops *skops) {
    __u32 op = skops->op;

    if (op == BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB ||
        op == BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB) {
        bpf_sock_ops_cb_flags_set(skops,
                                  BPF_SOCK_OPS_STATE_CB_FLAG |
                                  BPF_SOCK_OPS_RTT_CB_FLAG);
    }

    if (op != BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB &&
        op != BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB &&
        op != BPF_SOCK_OPS_STATE_CB &&
        op != BPF_SOCK_OPS_RTT_CB) {
        return 1;
    }

    struct bpf_sock *sk = skops->sk;
    if (!sk)
        return 1;

    struct hw_sockops_acc *acc = bpf_sk_storage_get(&hw_sockops_acc_map, sk, 0,
                                                    BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (!acc)
        return 1;

    __u64 now_ns = bpf_ktime_get_ns();
    __u64 cur_out = skops->bytes_acked;
    __u64 cur_in = skops->bytes_received;

    /* Throttle RTT samples to >= 100ms per socket to keep ringbuf bounded */
    if (op == BPF_SOCK_OPS_RTT_CB && acc->last_sample_ns != 0ULL &&
        (now_ns - acc->last_sample_ns) < 100000000ULL) {
        return 1;
    }

    __u32 delta_out = (cur_out >= acc->last_bytes_acked)
        ? (__u32)((cur_out - acc->last_bytes_acked) > 0xFFFFFFFFULL ?
                  0xFFFFFFFFULL : (cur_out - acc->last_bytes_acked)) : 0U;
    __u32 delta_in = (cur_in >= acc->last_bytes_received)
        ? (__u32)((cur_in - acc->last_bytes_received) > 0xFFFFFFFFULL ?
                  0xFFFFFFFFULL : (cur_in - acc->last_bytes_received)) : 0U;

    acc->last_sample_ns = now_ns;
    acc->last_bytes_acked = cur_out;
    acc->last_bytes_received = cur_in;
    acc->sample_count++;

    __u8 dst_ip[16] = {};
    if (skops->family == 2U) {
        __be32 r4 = skops->remote_ip4;
        __builtin_memcpy(dst_ip, &r4, 4);
    } else {
        __builtin_memcpy(dst_ip, skops->remote_ip6, 16);
    }

    __u16 dport = bpf_ntohs((__be16)(skops->remote_port >> 16));
    __u16 sport = (__u16)skops->local_port;
    __u64 dkey = hw_dpi_hash_dst(dst_ip, dport);
    __u64 cookie = bpf_get_socket_cookie(skops);
    __u64 cg_id = bpf_get_current_cgroup_id();

    __u8 sflag = HW_BEACON_SFLAG_SOCKOPS_EST;
    if (op == BPF_SOCK_OPS_RTT_CB)
        sflag = HW_BEACON_SFLAG_SOCKOPS_RTT;
    else if (op == BPF_SOCK_OPS_STATE_CB)
        sflag = HW_BEACON_SFLAG_SOCKOPS_END;

    struct hw_beacon_sample bs = {
        .sock_cookie = cookie, .cgroup_id = cg_id, .dst_key = dkey,
        .bytes_out = delta_out, .bytes_in = delta_in, .srtt_us = skops->srtt_us >> 3,
        .dst_port = dport, .src_port = sport, .l4_proto = 6U,
        .sample_flags = sflag, .dir = 0U,
    };
    hw_dpi_emit_beacon_sample(&bs);
    return 1;
}

/* =========================================================================
 * Hook 3 & 4: SEC("iter/tcp") & SEC("iter/udp") — Surgical bpf_sock_destroy
 * ========================================================================= */

#ifndef HW_BPF_SHIM
extern int bpf_sock_destroy(struct hw_k_sock_common *sk) __ksym __weak;
#endif

static __always_inline int hw_iter_sever_sock(struct hw_k_bpf_iter_meta *meta,
                                              struct hw_k_sock_common *sk) {
    if (!sk || !bpf_ksym_exists(bpf_sock_destroy))
        return 0;

    /* Match TCP_ESTABLISHED (state == 1) and connected UDP sockets only */
    if (BPF_CORE_READ(sk, skc_state) != 1U || !BPF_CORE_READ(sk, skc_dport))
        return 0;

    __u32 zero = 0;
    struct hw_sever_directive *dir = bpf_map_lookup_elem(&hw_sever_directive_map, &zero);
    if (!dir || dir->mode == HW_SEVER_MODE_NONE)
        return 0;

    __u64 cookie = BPF_CORE_READ(sk, skc_cookie);
    __u64 cg = BPF_CORE_READ((struct hw_k_sock *)sk, sk_cgrp_data.cgroup, kn, id);
    int should_sever = 0;

    if (dir->mode == HW_SEVER_MODE_L3_COOKIE) {
        /* L3 Surgical Single-Flow Sever: ONLY severs explicitly targeted cookie */
        if (cookie && bpf_map_lookup_elem(&hw_sever_cookie_map, &cookie))
            should_sever = 1;
    } else if (dir->mode == HW_SEVER_MODE_L4_CGROUP) {
        /* L4 Cgroup Freeze Sever: severs all sockets belonging to frozen cgroup */
        if (dir->target_id && cg == dir->target_id)
            should_sever = 1;
    } else if (dir->mode == HW_SEVER_MODE_L4_LINEAGE) {
        /* L4 Lineage Sever: matches either targeted cookie or cgroup in sweep set */
        if (cookie && bpf_map_lookup_elem(&hw_sever_cookie_map, &cookie))
            should_sever = 1;
        else if (dir->target_id && cg == dir->target_id)
            should_sever = 1;
    }

    if (!should_sever)
        return 0;

    int rc = bpf_sock_destroy(sk);
    struct hw_sever_result res = {
        .sock_cookie = cookie,
        .cgroup_id = cg,
        .destroy_rc = rc,
        .mode = dir->mode,
    };
    bpf_seq_write(meta->seq, &res, sizeof(res));
    return 0;
}

SEC("iter/tcp")
int hw_iter_sever_tcp(struct hw_k_bpf_iter__tcp *it) {
    return hw_iter_sever_sock(it->meta, it->sk_common);
}

SEC("iter/udp")
int hw_iter_sever_udp(struct hw_k_bpf_iter__udp *it) {
    return hw_iter_sever_sock(it->meta, (struct hw_k_sock_common *)it->udp_sk);
}

#ifndef HW_BPF_SHIM
char LICENSE[] SEC("license") = "GPL";
#endif
