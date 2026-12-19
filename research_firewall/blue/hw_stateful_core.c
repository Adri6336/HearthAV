/*
 * HearthWall Pillar A — Deterministic C11 Stateful Packet & Anti-Desync Engine
 * (HearthAV Research Branch 3, Cycle 2: Hypotheses H1 & H2)
 *
 * Strictly C11, zero malloc/free during hw_process_packet() and hw_bench_batch(),
 * fixed arena slab <= 16 MiB, ASan/UBSan clean.
 */

#define _POSIX_C_SOURCE 200809L

#include "hw_stateful_core.h"

#include <limits.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* =========================================================================
 * Constants & Compile-Time Slab Dimensions
 * ========================================================================= */

#define HW_AF_INET              2U
#define HW_AF_INET6             10U

#define HW_IPPROTO_ICMP         1U
#define HW_IPPROTO_TCP          6U
#define HW_IPPROTO_UDP          17U
#define HW_IPPROTO_IPV6_HOP     0U
#define HW_IPPROTO_IPV6_ROUTE   43U
#define HW_IPPROTO_IPV6_FRAG    44U
#define HW_IPPROTO_ESP          50U
#define HW_IPPROTO_AH           51U
#define HW_IPPROTO_ICMPV6       58U
#define HW_IPPROTO_IPV6_NONE    59U
#define HW_IPPROTO_IPV6_DEST    60U

/* Flow slab: 16,384 buckets x 4 ways = 65,536 flows x 192 B = 12.00 MiB */
#define HW_FLOW_BUCKETS         16384U
#define HW_FLOW_WAYS            4U
#define HW_FLOW_MAX             (HW_FLOW_BUCKETS * HW_FLOW_WAYS)

/* Fragment table: 512 buckets x 4 ways = 2,048 entries + 128 x 8 KiB reasm bufs */
#define HW_FRAG_BUCKETS         512U
#define HW_FRAG_WAYS            4U
#define HW_FRAG_SLOTS           (HW_FRAG_BUCKETS * HW_FRAG_WAYS)
#define HW_FRAG_BUFS            128U
#define HW_FRAG_MAX_FRAGS       16U
#define HW_FRAG_MAX_REASM       8192U
#define HW_FRAG_TTL_NS          2000000000ULL /* 2 seconds */
#define HW_FRAG_MIN_NONFINAL    60U           /* RFC 1858 / max TCP hdr */
#define HW_FRAG_BUF_NONE        0xFFFFU

/* IPv6 extension header bounds */
#define HW_IPV6_MAX_EXT_HDRS    4U
#define HW_IPV6_MAX_PAD_RUN     7U

/* TCP overlap exact byte ring + wider segment hash ring */
#define HW_OVL_SLOTS            512U
#define HW_OVL_WIN              4096U
#define HW_OVL_WIN_MASK         (HW_OVL_WIN - 1U)
#define HW_OVL_VALID_WORDS      (HW_OVL_WIN / 64U)
#define HW_OVL_SEGS             32U
#define HW_OVL_NONE             0xFFFFU
#define HW_OVL_WIDE_WINDOW      65536U

/* TCP flags */
#define HW_TH_FIN               0x01U
#define HW_TH_SYN               0x02U
#define HW_TH_RST               0x04U
#define HW_TH_PSH               0x08U
#define HW_TH_ACK               0x10U
#define HW_TH_URG               0x20U

/* TCP timeouts (ns) */
#define HW_TTL_SYN_NS           15000000000ULL    /* 15 s */
#define HW_TTL_UDP_NEW_NS       30000000000ULL    /* 30 s */
#define HW_TTL_UDP_BIDIR_NS     180000000000ULL   /* 180 s */
#define HW_TTL_ESTAB_NS         3600000000000ULL  /* 3600 s */
#define HW_TTL_FIN_NS           120000000000ULL   /* 120 s */
#define HW_TTL_TIMEWAIT_NS      60000000000ULL    /* 60 s */
#define HW_TTL_CLOSED_NS        2000000000ULL     /* 2 s */
#define HW_PAWS_IDLE_WRAP_NS    (24ULL * 86400ULL * 1000000000ULL)

/* SYN-cookie shield watermarks */
#define HW_SYN_HIGH_WATERMARK   8192U
#define HW_SYN_RATE_THRESHOLD   4096U
#define HW_SYN_EPOCH_NS         60000000000ULL    /* 60 s per cookie epoch */

/* ICMP covert payload ceiling (aligned with RFC 8200 1280B min MTU) */
#define HW_ICMP_MAX_PAYLOAD     1280U

/* Per-direction flags */
#define HW_DIRF_TS_OK           (1U << 0)
#define HW_DIRF_SACK_OK         (1U << 1)
#define HW_DIRF_HAS_TTL         (1U << 2)
#define HW_DIRF_FIN_SENT        (1U << 3)
#define HW_DIRF_WSCALE_SENT     (1U << 4)

/* Flow-level flags */
#define HW_FLF_SYNACK_SEEN      (1U << 0)
#define HW_FLF_SIMUL_OPEN       (1U << 1)
#define HW_FLF_MD5_OK           (1U << 2)
#define HW_FLF_BIDIR            (1U << 3)
#define HW_FLF_DESYNC           (1U << 4)
#define HW_FLF_WSCALE_ACTIVE    (1U << 5)
#define HW_FLF_TFO_OK           (1U << 6)
#define HW_FLF_TS_ACTIVE        (1U << 7)

/* Fragment entry states */
#define HW_FRAG_EMPTY           0U
#define HW_FRAG_ACTIVE          1U
#define HW_FRAG_POISONED        2U
#define HW_FRAGF_HAS_FIRST      (1U << 0)
#define HW_FRAGF_HAS_LAST       (1U << 1)

/* =========================================================================
 * Internal Data Structures (All Fixed-Size, Packed/Aligned)
 * ========================================================================= */

typedef struct hw_tcp_dir {
    uint32_t seq_nxt;
    uint32_t ack_una;
    uint32_t max_win;
    uint32_t win_eff;
    uint32_t ts_recent;
    uint16_t ovl_slot;
    uint8_t  wscale;
    uint8_t  baseline_ttl;
    uint8_t  min_ttl;
    uint8_t  zwp_count;
    uint8_t  flags;
    uint8_t  pad;
} hw_tcp_dir_t;

_Static_assert(sizeof(hw_tcp_dir_t) == 28, "hw_tcp_dir_t size");

typedef struct hw_flow_entry {
    /* Cacheline 0 (64 bytes) */
    uint64_t key_hash;
    uint64_t last_seen_ns;
    uint8_t  ip_a[16];
    uint8_t  ip_b[16];
    uint16_t port_a;
    uint16_t port_b;
    uint8_t  family;
    uint8_t  proto;
    uint8_t  in_use;
    uint8_t  orig_is_a;
    uint8_t  tcp_state;
    uint8_t  prio;
    uint8_t  flags;
    uint8_t  orig_dir;
    uint32_t pkts_orig;

    /* Cacheline 1 + 2 (128 bytes) */
    uint64_t bytes_orig;
    uint64_t bytes_repl;
    uint32_t pkts_repl;
    uint32_t icmp_echo_seq;
    hw_tcp_dir_t orig;
    hw_tcp_dir_t repl;
    uint64_t inline_hash[2];
    uint32_t inline_seq[2];
    uint16_t inline_len[2];
    uint16_t challenge_acks;
    uint16_t overlap_conflicts;
    uint8_t  pad_end[16];
} hw_flow_entry_t;

_Static_assert(sizeof(hw_flow_entry_t) == 192, "hw_flow_entry_t must be exactly 192 bytes");

typedef struct hw_frag_interval {
    uint16_t start;
    uint16_t end;
} hw_frag_interval_t;

typedef struct hw_frag_entry {
    uint64_t key_hash;
    uint64_t first_seen_ns;
    uint64_t last_seen_ns;
    uint8_t  src_ip[16];
    uint8_t  dst_ip[16];
    uint32_t frag_id;
    uint32_t total_len;
    uint32_t bytes_rcvd;
    uint16_t buf_idx;
    uint8_t  frag_count;
    uint8_t  family;
    uint8_t  proto;
    uint8_t  state;
    uint8_t  flags;
    uint8_t  ip_hdr_len;
    uint8_t  ttl;
    uint8_t  pad[3];
    hw_frag_interval_t intervals[HW_FRAG_MAX_FRAGS];
} hw_frag_entry_t;

typedef struct hw_frag_data {
    uint8_t  saved_hdr[64];
    uint8_t  payload[HW_FRAG_MAX_REASM];
    uint32_t owner_slot;
    uint8_t  in_use;
    uint8_t  pad[3];
} hw_frag_data_t;

typedef struct hw_ovl_seg {
    uint32_t seq;
    uint16_t len;
    uint16_t valid;
    uint64_t hash;
} hw_ovl_seg_t;

typedef struct hw_ovl_slot {
    uint8_t      data[HW_OVL_WIN];
    uint64_t     valid_bits[HW_OVL_VALID_WORDS];
    hw_ovl_seg_t segs[HW_OVL_SEGS];
    uint64_t     last_used_ns;
    uint32_t     win_base;
    uint32_t     max_end;
    uint32_t     evicted_max_end;
    uint32_t     owner_flow;
    uint8_t      owner_is_orig;
    uint8_t      in_use;
    uint8_t      initialized;
    uint8_t      seg_head;
    uint8_t      has_evicted;
    uint8_t      pad_ovl[3];
} hw_ovl_slot_t;

struct hw_engine {
    uint64_t key_k0;
    uint64_t key_k1;
    uint32_t cfg_flags;
    uint32_t ovl_next_cursor;
    uint32_t frag_buf_cursor;
    uint32_t syn_window_count;
    uint64_t syn_window_start_ns;
    uint64_t syncookie_last_ns;
    uint8_t  syncookie_ever_issued;
    uint8_t  pad_ctrl[7];

    hw_stats_t stats;

    /* Single static reassembly scratch buffer (never malloc'd) */
    uint8_t reasm_scratch[HW_FRAG_MAX_REASM + 64U];

    /* Fixed slabs */
    hw_flow_entry_t flows[HW_FLOW_MAX];
    hw_frag_entry_t frags[HW_FRAG_SLOTS];
    hw_frag_data_t  frag_bufs[HW_FRAG_BUFS];
    hw_ovl_slot_t   ovl_pool[HW_OVL_SLOTS];
};

_Static_assert(sizeof(struct hw_engine) <= 16U * 1024U * 1024U,
               "Total hw_engine fixed slab MUST be <= 16 MiB");

/* =========================================================================
 * UB-Free Byte & Sequence Helpers
 * ========================================================================= */

static inline uint16_t hw_rd16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t hw_rd32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
}

static inline uint64_t hw_rd64_le(const uint8_t *p) {
    return  (uint64_t)p[0]        | ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static inline void hw_wr16_be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFU);
}

static inline bool seq_lt(uint32_t a, uint32_t b) {
    return ((uint32_t)(a - b) & 0x80000000U) != 0U;
}

static inline bool seq_leq(uint32_t a, uint32_t b) {
    return a == b || seq_lt(a, b);
}

static inline bool seq_gt(uint32_t a, uint32_t b) {
    return seq_lt(b, a);
}

static inline bool seq_geq(uint32_t a, uint32_t b) {
    return a == b || seq_gt(a, b);
}

static inline uint64_t hw_rotl64(uint64_t x, unsigned int b) {
    return (x << b) | (x >> (64U - b));
}

/* =========================================================================
 * True Cryptographic SipHash-2-4 (Aumasson & Bernstein)
 * ========================================================================= */

#define HW_SIPROUND() do {              \
    v0 += v1; v1 = hw_rotl64(v1, 13);   \
    v1 ^= v0; v0 = hw_rotl64(v0, 32);   \
    v2 += v3; v3 = hw_rotl64(v3, 16);   \
    v3 ^= v2;                           \
    v0 += v3; v3 = hw_rotl64(v3, 21);   \
    v3 ^= v0;                           \
    v2 += v1; v1 = hw_rotl64(v1, 17);   \
    v1 ^= v2; v2 = hw_rotl64(v2, 32);   \
} while (0)

uint64_t hw_siphash24(uint64_t k0, uint64_t k1, const uint8_t *data, size_t len) {
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;

    const size_t blocks = len / 8U;
    for (size_t i = 0; i < blocks; ++i) {
        uint64_t m = hw_rd64_le(data + i * 8U);
        v3 ^= m;
        HW_SIPROUND();
        HW_SIPROUND();
        v0 ^= m;
    }

    uint64_t b = ((uint64_t)(len & 0xFFU)) << 56;
    const uint8_t *rem = data + blocks * 8U;
    switch (len & 7U) {
        case 7: b |= ((uint64_t)rem[6]) << 48; /* fallthrough */
        case 6: b |= ((uint64_t)rem[5]) << 40; /* fallthrough */
        case 5: b |= ((uint64_t)rem[4]) << 32; /* fallthrough */
        case 4: b |= ((uint64_t)rem[3]) << 24; /* fallthrough */
        case 3: b |= ((uint64_t)rem[2]) << 16; /* fallthrough */
        case 2: b |= ((uint64_t)rem[1]) << 8;  /* fallthrough */
        case 1: b |=  (uint64_t)rem[0];        /* fallthrough */
        case 0: break;
    }

    v3 ^= b;
    HW_SIPROUND();
    HW_SIPROUND();
    v0 ^= b;

    v2 ^= 0xffULL;
    HW_SIPROUND();
    HW_SIPROUND();
    HW_SIPROUND();
    HW_SIPROUND();

    return v0 ^ v1 ^ v2 ^ v3;
}

/* =========================================================================
 * RFC 1071 / 793 / 8200 Internet Checksum Helpers
 * ========================================================================= */

static uint32_t hw_csum_add_buf(uint32_t sum, const uint8_t *buf, uint32_t len) {
    uint32_t i = 0;
    while (i + 1U < len) {
        sum += (uint32_t)hw_rd16_be(buf + i);
        i += 2U;
    }
    if (i < len) {
        sum += ((uint32_t)buf[i]) << 8;
    }
    return sum;
}

static uint16_t hw_csum_fold(uint32_t sum) {
    while (sum >> 16) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return (uint16_t)sum;
}

static bool hw_verify_ipv4_hdr_csum(const uint8_t *hdr, uint32_t hdr_len) {
    uint32_t sum = hw_csum_add_buf(0, hdr, hdr_len);
    return hw_csum_fold(sum) == 0xFFFFU;
}

static uint16_t hw_compute_ipv4_hdr_csum(const uint8_t *hdr, uint32_t hdr_len) {
    uint32_t sum = hw_csum_add_buf(0, hdr, hdr_len);
    return (uint16_t)(~hw_csum_fold(sum));
}

static bool hw_verify_l4_csum(uint8_t wire_family,
                              const uint8_t wire_src[16],
                              const uint8_t wire_dst[16],
                              uint8_t proto,
                              const uint8_t *l4,
                              uint32_t l4_len) {
    uint32_t sum = 0;
    if (wire_family == HW_AF_INET) {
        sum = hw_csum_add_buf(sum, wire_src, 4U);
        sum = hw_csum_add_buf(sum, wire_dst, 4U);
        sum += (uint32_t)proto;
        sum += l4_len;
    } else {
        sum = hw_csum_add_buf(sum, wire_src, 16U);
        sum = hw_csum_add_buf(sum, wire_dst, 16U);
        sum += (l4_len >> 16) & 0xFFFFU;
        sum += l4_len & 0xFFFFU;
        sum += (uint32_t)proto;
    }
    sum = hw_csum_add_buf(sum, l4, l4_len);
    return hw_csum_fold(sum) == 0xFFFFU;
}

static bool hw_verify_icmpv4_csum(const uint8_t *l4, uint32_t l4_len) {
    uint32_t sum = hw_csum_add_buf(0, l4, l4_len);
    return hw_csum_fold(sum) == 0xFFFFU;
}

/* =========================================================================
 * Canonical IP Normalization & Tuple Hashing
 * ========================================================================= */

static bool hw_is_ipv4_mapped_v6(const uint8_t ip[16]) {
    static const uint8_t prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
    return memcmp(ip, prefix, 12) == 0;
}

typedef struct hw_tuple {
    uint8_t  ip_a[16];
    uint8_t  ip_b[16];
    uint16_t port_a;
    uint16_t port_b;
    uint8_t  family;
    uint8_t  proto;
    uint8_t  src_is_a;
    uint8_t  mapped_v4;
    uint64_t hash;
} hw_tuple_t;

static void hw_canonicalize_ip(uint8_t wire_family,
                               const uint8_t wire_src[16],
                               const uint8_t wire_dst[16],
                               uint8_t *out_family,
                               uint8_t out_src[16],
                               uint8_t out_dst[16],
                               uint8_t *out_mapped) {
    memset(out_src, 0, 16);
    memset(out_dst, 0, 16);
    *out_mapped = 0;

    if (wire_family == HW_AF_INET) {
        *out_family = HW_AF_INET;
        memcpy(out_src, wire_src, 4);
        memcpy(out_dst, wire_dst, 4);
    } else if (hw_is_ipv4_mapped_v6(wire_src) && hw_is_ipv4_mapped_v6(wire_dst)) {
        *out_family = HW_AF_INET;
        memcpy(out_src, wire_src + 12, 4);
        memcpy(out_dst, wire_dst + 12, 4);
        *out_mapped = 1;
    } else {
        *out_family = HW_AF_INET6;
        memcpy(out_src, wire_src, 16);
        memcpy(out_dst, wire_dst, 16);
    }
}

static void hw_make_tuple(const hw_engine_t *eng,
                          uint8_t wire_family,
                          const uint8_t wire_src[16],
                          const uint8_t wire_dst[16],
                          uint16_t sport,
                          uint16_t dport,
                          uint8_t proto,
                          hw_tuple_t *t) {
    uint8_t c_src[16], c_dst[16];
    hw_canonicalize_ip(wire_family, wire_src, wire_dst,
                       &t->family, c_src, c_dst, &t->mapped_v4);
    t->proto = proto;

    int cmp = memcmp(c_src, c_dst, 16);
    if (cmp < 0 || (cmp == 0 && sport <= dport)) {
        memcpy(t->ip_a, c_src, 16);
        memcpy(t->ip_b, c_dst, 16);
        t->port_a = sport;
        t->port_b = dport;
        t->src_is_a = 1;
    } else {
        memcpy(t->ip_a, c_dst, 16);
        memcpy(t->ip_b, c_src, 16);
        t->port_a = dport;
        t->port_b = sport;
        t->src_is_a = 0;
    }

    uint8_t buf[38];
    memcpy(buf, t->ip_a, 16);
    memcpy(buf + 16, t->ip_b, 16);
    hw_wr16_be(buf + 32, t->port_a);
    hw_wr16_be(buf + 34, t->port_b);
    buf[36] = t->family;
    buf[37] = t->proto;
    t->hash = hw_siphash24(eng->key_k0, eng->key_k1, buf, sizeof(buf));
}

/* =========================================================================
 * TCP Overlap Exact-Byte Ring + 64 KiB Segment Hash Ring Pool
 * ========================================================================= */

static void hw_ovl_detach(hw_engine_t *eng, uint16_t slot_idx) {
    if (slot_idx >= HW_OVL_SLOTS) return;
    hw_ovl_slot_t *s = &eng->ovl_pool[slot_idx];
    if (s->in_use && s->owner_flow < HW_FLOW_MAX) {
        hw_flow_entry_t *f = &eng->flows[s->owner_flow];
        hw_tcp_dir_t *d = s->owner_is_orig ? &f->orig : &f->repl;
        if (d->ovl_slot == slot_idx) {
            d->ovl_slot = HW_OVL_NONE;
        }
    }
    memset(s, 0, sizeof(*s));
}

static uint16_t hw_ovl_alloc(hw_engine_t *eng, uint32_t flow_idx, uint8_t is_orig,
                             uint32_t init_base, uint64_t now_ns) {
    /* Fast scan for a free slot starting from cursor */
    for (uint32_t i = 0; i < HW_OVL_SLOTS; ++i) {
        uint32_t idx = (eng->ovl_next_cursor + i) % HW_OVL_SLOTS;
        if (!eng->ovl_pool[idx].in_use) {
            eng->ovl_next_cursor = (idx + 1U) % HW_OVL_SLOTS;
            hw_ovl_slot_t *s = &eng->ovl_pool[idx];
            memset(s, 0, sizeof(*s));
            s->in_use = 1;
            s->initialized = 1;
            s->owner_flow = flow_idx;
            s->owner_is_orig = is_orig;
            s->win_base = init_base;
            s->max_end = init_base;
            s->last_used_ns = now_ns;
            return (uint16_t)idx;
        }
    }

    /* Pool full: evict oldest LRU slot */
    uint32_t victim = 0;
    uint64_t oldest = UINT64_MAX;
    for (uint32_t i = 0; i < HW_OVL_SLOTS; ++i) {
        if (eng->ovl_pool[i].last_used_ns < oldest) {
            oldest = eng->ovl_pool[i].last_used_ns;
            victim = i;
        }
    }
    hw_ovl_detach(eng, (uint16_t)victim);
    hw_ovl_slot_t *s = &eng->ovl_pool[victim];
    s->in_use = 1;
    s->initialized = 1;
    s->owner_flow = flow_idx;
    s->owner_is_orig = is_orig;
    s->win_base = init_base;
    s->max_end = init_base;
    s->last_used_ns = now_ns;
    return (uint16_t)victim;
}

static inline bool hw_ovl_bit_get(const hw_ovl_slot_t *s, uint32_t ring_idx) {
    return ((s->valid_bits[ring_idx >> 6] >> (ring_idx & 63U)) & 1ULL) != 0ULL;
}

static inline void hw_ovl_bit_set(hw_ovl_slot_t *s, uint32_t ring_idx) {
    s->valid_bits[ring_idx >> 6] |= (1ULL << (ring_idx & 63U));
}

static inline void hw_ovl_bit_clr(hw_ovl_slot_t *s, uint32_t ring_idx) {
    s->valid_bits[ring_idx >> 6] &= ~(1ULL << (ring_idx & 63U));
}

/*
 * Return codes for hw_ovl_check_and_record:
 *   0 = clean new data (or partial overlap with 100% identical bytes + new bytes)
 *   1 = exact benign retransmission (all bytes already seen and identical)
 *  -1 = HARD CONFLICT (different bytes for overlapping SEQ range!)
 */
static int hw_ovl_check_and_record(hw_engine_t *eng,
                                   hw_flow_entry_t *flow,
                                   uint32_t flow_idx,
                                   uint8_t is_orig,
                                   uint32_t seq,
                                   const uint8_t *payload,
                                   uint32_t len,
                                   uint64_t now_ns) {
    if (len == 0) return 0;

    hw_tcp_dir_t *d = is_orig ? &flow->orig : &flow->repl;
    int dir_slot = is_orig ? 0 : 1;

    if (d->ovl_slot == HW_OVL_NONE) {
        /* Check inline fallback first if previously recorded */
        if (flow->inline_len[dir_slot] > 0 &&
            flow->inline_seq[dir_slot] == seq &&
            flow->inline_len[dir_slot] == (uint16_t)len) {
            uint64_t h = hw_siphash24(eng->key_k0, eng->key_k1, payload, len);
            if (h != flow->inline_hash[dir_slot]) {
                return -1;
            }
            return 1;
        }
        uint32_t init_base = seq;
        if (seq_leq(d->ack_una, seq) && (uint32_t)(seq - d->ack_una) < HW_OVL_WIN) {
            init_base = d->ack_una;
        }
        d->ovl_slot = hw_ovl_alloc(eng, flow_idx, is_orig, init_base, now_ns);
    }

    hw_ovl_slot_t *s = &eng->ovl_pool[d->ovl_slot];
    s->last_used_ns = now_ns;

    uint32_t seg_end = seq + len;
    uint32_t win_end = s->win_base + HW_OVL_WIN;

    bool seg_ring_matched = false;
    uint64_t seg_hash = 0;
    bool seg_hash_computed = false;
    uint32_t seen_bytes = 0;
    uint32_t checked_bytes = 0;

    /*
     * Fast path: strictly advancing in-order segment (seq >= s->max_end) cannot
     * overlap any previously recorded byte or segment in segs[] / evicted space.
     */
    if (seq_lt(seq, s->max_end)) {
        /* Scan 32-segment hash & interval ring for exact match OR evicted partial overlap */
        bool partial_evicted_overlap = false;
        for (uint32_t i = 0; i < HW_OVL_SEGS; ++i) {
            if (!s->segs[i].valid) continue;
            uint32_t s_start = s->segs[i].seq;
            uint32_t s_end   = s_start + (uint32_t)s->segs[i].len;
            if (s_start == seq && s->segs[i].len == (uint16_t)len) {
                if (!seg_hash_computed) {
                    seg_hash = hw_siphash24(eng->key_k0, eng->key_k1, payload, len);
                    seg_hash_computed = true;
                }
                if (s->segs[i].hash != seg_hash) {
                    return -1; /* Hash conflict on retransmitted segment! */
                }
                seg_ring_matched = true;
                break;
            }
            if (seq_lt(seq, s_end) && seq_gt(seg_end, s_start)) {
                uint32_t ovl_lo = seq_gt(seq, s_start) ? seq : s_start;
                /* If overlap extends behind exact byte ring, byte-identity cannot be verified */
                if (seq_lt(ovl_lo, s->win_base)) {
                    partial_evicted_overlap = true;
                }
            }
        }
        if (!seg_ring_matched && partial_evicted_overlap) {
            return -1; /* Sub-segment / straddling overlap into evicted byte-ring zone! */
        }
        /* Also catch ring-eviction overlap beyond 32-segment ring history */
        if (!seg_ring_matched && s->has_evicted &&
            seq_lt(seq, s->evicted_max_end) && seq_lt(seq, s->win_base)) {
            return -1;
        }

        /* Check byte-level overlap against current 4096-byte exact sliding window */
        if (seq_lt(seq, win_end) && seq_gt(seg_end, s->win_base)) {
            uint32_t ovl_start = seq_gt(seq, s->win_base) ? seq : s->win_base;
            uint32_t ovl_end   = seq_lt(seg_end, win_end) ? seg_end : win_end;
            uint32_t ovl_count = ovl_end - ovl_start;
            uint32_t pay_off   = ovl_start - seq;

            for (uint32_t k = 0; k < ovl_count; ++k) {
                uint32_t ridx = (ovl_start + k) & HW_OVL_WIN_MASK;
                if (hw_ovl_bit_get(s, ridx)) {
                    ++seen_bytes;
                    if (s->data[ridx] != payload[pay_off + k]) {
                        return -1; /* Byte-level TCP overlap conflict! */
                    }
                }
                ++checked_bytes;
            }
        }

        /* Pure identical retransmission? */
        if (seen_bytes == len || (seg_ring_matched && checked_bytes == seen_bytes)) {
            return 1;
        }
    }

    /* Slide exact byte window forward if seg_end exceeds win_end */
    if (seq_gt(seg_end, win_end)) {
        uint32_t new_base = seg_end - HW_OVL_WIN;
        uint32_t slide = new_base - s->win_base;
        if (slide >= HW_OVL_WIN) {
            memset(s->valid_bits, 0, sizeof(s->valid_bits));
        } else {
            for (uint32_t k = 0; k < slide; ++k) {
                hw_ovl_bit_clr(s, (s->win_base + k) & HW_OVL_WIN_MASK);
            }
        }
        s->win_base = new_base;
        win_end = s->win_base + HW_OVL_WIN;
    }

    /* Record new bytes strictly first-seen-wins (Linux tcp_data_queue parity) */
    if (seq_lt(seq, win_end) && seq_gt(seg_end, s->win_base)) {
        uint32_t wr_start = seq_gt(seq, s->win_base) ? seq : s->win_base;
        uint32_t wr_end   = seq_lt(seg_end, win_end) ? seg_end : win_end;
        uint32_t wr_count = wr_end - wr_start;
        uint32_t pay_off  = wr_start - seq;

        for (uint32_t k = 0; k < wr_count; ++k) {
            uint32_t ridx = (wr_start + k) & HW_OVL_WIN_MASK;
            if (!hw_ovl_bit_get(s, ridx)) {
                s->data[ridx] = payload[pay_off + k];
                hw_ovl_bit_set(s, ridx);
            }
        }
    }

    if (seq_gt(seg_end, s->max_end)) {
        s->max_end = seg_end;
    }

    /* Record in wider 32-segment SipHash ring & inline fallback */
    if (!seg_hash_computed) {
        seg_hash = hw_siphash24(eng->key_k0, eng->key_k1, payload, len);
    }
    uint8_t sh = s->seg_head & (HW_OVL_SEGS - 1U);
    if (s->segs[sh].valid) {
        uint32_t ev_end = s->segs[sh].seq + (uint32_t)s->segs[sh].len;
        if (!s->has_evicted || seq_gt(ev_end, s->evicted_max_end)) {
            s->evicted_max_end = ev_end;
            s->has_evicted = 1;
        }
    }
    s->segs[sh].seq = seq;
    s->segs[sh].len = (uint16_t)(len <= 65535U ? len : 65535U);
    s->segs[sh].valid = 1;
    s->segs[sh].hash = seg_hash;
    s->seg_head = (uint8_t)((s->seg_head + 1U) & (HW_OVL_SEGS - 1U));

    flow->inline_seq[dir_slot] = seq;
    flow->inline_len[dir_slot] = (uint16_t)(len <= 65535U ? len : 65535U);
    flow->inline_hash[dir_slot] = seg_hash;

    return 0;
}

/* =========================================================================
 * Flow Table Lookup, Timeout & Priority-Pinned Eviction (H2)
 * ========================================================================= */

static uint64_t hw_flow_ttl_ns(const hw_flow_entry_t *f) {
    if (f->proto == HW_IPPROTO_TCP) {
        switch (f->tcp_state) {
            case HW_TCP_SYN_SENT:
            case HW_TCP_SYN_RECV:    return HW_TTL_SYN_NS;
            case HW_TCP_ESTABLISHED: return HW_TTL_ESTAB_NS;
            case HW_TCP_FIN_WAIT_1:
            case HW_TCP_FIN_WAIT_2:
            case HW_TCP_CLOSE_WAIT:
            case HW_TCP_CLOSING:
            case HW_TCP_LAST_ACK:    return HW_TTL_FIN_NS;
            case HW_TCP_TIME_WAIT:   return HW_TTL_TIMEWAIT_NS;
            case HW_TCP_CLOSED:
            default:                 return HW_TTL_CLOSED_NS;
        }
    }
    return (f->flags & HW_FLF_BIDIR) ? HW_TTL_UDP_BIDIR_NS : HW_TTL_UDP_NEW_NS;
}

static bool hw_flow_is_expired(const hw_flow_entry_t *f, uint64_t now_ns) {
    if (!f->in_use) return true;
    if (now_ns <= f->last_seen_ns) return false;
    return (now_ns - f->last_seen_ns) > hw_flow_ttl_ns(f);
}

static void hw_flow_release_slot(hw_engine_t *eng, uint32_t idx, bool count_evict) {
    hw_flow_entry_t *f = &eng->flows[idx];
    if (!f->in_use) return;

    hw_ovl_detach(eng, f->orig.ovl_slot);
    hw_ovl_detach(eng, f->repl.ovl_slot);

    if (eng->stats.flows_active > 0) eng->stats.flows_active--;
    if (f->prio == HW_PRIO_PINNED && eng->stats.flows_pinned_active > 0) {
        eng->stats.flows_pinned_active--;
    }
    if (f->proto == HW_IPPROTO_TCP &&
        (f->tcp_state == HW_TCP_SYN_SENT || f->tcp_state == HW_TCP_SYN_RECV) &&
        eng->stats.syn_unverified_active > 0) {
        eng->stats.syn_unverified_active--;
    }
    if (count_evict) {
        if (f->prio >= HW_PRIO_ESTABLISHED) {
            eng->stats.flows_evicted_high_prio++;
        } else {
            eng->stats.flows_evicted_low_prio++;
        }
    }

    memset(f, 0, sizeof(*f));
    f->orig.ovl_slot = HW_OVL_NONE;
    f->repl.ovl_slot = HW_OVL_NONE;
}

static bool hw_flow_matches(const hw_flow_entry_t *f, const hw_tuple_t *t) {
    return f->in_use &&
           f->key_hash == t->hash &&
           f->family == t->family &&
           f->proto == t->proto &&
           f->port_a == t->port_a &&
           f->port_b == t->port_b &&
           memcmp(f->ip_a, t->ip_a, 16) == 0 &&
           memcmp(f->ip_b, t->ip_b, 16) == 0;
}

static uint32_t hw_flow_lookup(const hw_engine_t *eng, const hw_tuple_t *t) {
    uint32_t bucket = (uint32_t)(t->hash & (HW_FLOW_BUCKETS - 1U));
    uint32_t base = bucket * HW_FLOW_WAYS;
    for (uint32_t w = 0; w < HW_FLOW_WAYS; ++w) {
        if (hw_flow_matches(&eng->flows[base + w], t)) {
            return base + w;
        }
    }
    return UINT32_MAX;
}

/*
 * Priority-Pinned Bucket Allocation:
 *  - Pass 1: Free or expired way in the 4-way bucket.
 *  - Pass 2: Victim with lowest prio strictly eligible for eviction:
 *      * Low-prio flows (tier 0 or 1) can NEVER evict tier >= 2 (ESTABLISHED or PINNED)!
 *      * Tier 2 flows prefer evicting tier 0/1, may evict oldest tier 2 if full, NEVER tier 3!
 *      * Tier 3 (PINNED) may evict oldest tier <= 2, NEVER another tier 3!
 *  Returns slot index or UINT32_MAX if protected (no evictable victim).
 */
static uint32_t hw_flow_alloc(hw_engine_t *eng, const hw_tuple_t *t,
                              uint8_t new_prio, uint64_t now_ns) {
    uint32_t bucket = (uint32_t)(t->hash & (HW_FLOW_BUCKETS - 1U));
    uint32_t base = bucket * HW_FLOW_WAYS;

    uint32_t chosen = UINT32_MAX;

    /* Pass 1: Free or expired */
    for (uint32_t w = 0; w < HW_FLOW_WAYS; ++w) {
        uint32_t idx = base + w;
        if (!eng->flows[idx].in_use) {
            chosen = idx;
            break;
        }
        if (hw_flow_is_expired(&eng->flows[idx], now_ns)) {
            hw_flow_release_slot(eng, idx, false);
            chosen = idx;
            break;
        }
    }

    if (chosen == UINT32_MAX) {
        /* Pass 2: Strict priority-pinned victim selection */
        uint32_t victim = UINT32_MAX;
        uint8_t  victim_prio = 255;
        uint64_t victim_ts = UINT64_MAX;

        for (uint32_t w = 0; w < HW_FLOW_WAYS; ++w) {
            uint32_t idx = base + w;
            const hw_flow_entry_t *f = &eng->flows[idx];

            /* NEVER evict a PINNED flow (tier 3) */
            if (f->prio >= HW_PRIO_PINNED) continue;

            /* Low-tier incoming flows (0 or 1) NEVER evict ESTABLISHED+ (tier >= 2) */
            if (new_prio < HW_PRIO_ESTABLISHED && f->prio >= HW_PRIO_ESTABLISHED) continue;

            /* Never evict strictly higher priority */
            if (f->prio > new_prio) continue;

            if (f->prio < victim_prio || (f->prio == victim_prio && f->last_seen_ns < victim_ts)) {
                victim_prio = f->prio;
                victim_ts = f->last_seen_ns;
                victim = idx;
            }
        }

        if (victim == UINT32_MAX) {
            return UINT32_MAX;
        }

        hw_flow_release_slot(eng, victim, true);
        chosen = victim;
    }

    {
        hw_flow_entry_t *f = &eng->flows[chosen];
        memset(f, 0, sizeof(*f));
        f->key_hash = t->hash;
        f->last_seen_ns = now_ns;
        memcpy(f->ip_a, t->ip_a, 16);
        memcpy(f->ip_b, t->ip_b, 16);
        f->port_a = t->port_a;
        f->port_b = t->port_b;
        f->family = t->family;
        f->proto = t->proto;
        f->in_use = 1;
        f->orig_is_a = t->src_is_a;
        f->prio = new_prio;
        f->orig.ovl_slot = HW_OVL_NONE;
        f->repl.ovl_slot = HW_OVL_NONE;

        eng->stats.flows_active++;
        eng->stats.flows_created++;
        if (new_prio == HW_PRIO_PINNED) {
            eng->stats.flows_pinned_active++;
        }
        return chosen;
    }
}

static void hw_flow_set_prio(hw_engine_t *eng, hw_flow_entry_t *f, uint8_t new_prio) {
    if (new_prio > HW_PRIO_PINNED) new_prio = HW_PRIO_PINNED;
    if (new_prio <= f->prio) return;
    if (f->prio < HW_PRIO_PINNED && new_prio == HW_PRIO_PINNED) {
        eng->stats.flows_pinned_active++;
    }
    f->prio = new_prio;
}

static void hw_flow_leave_syn_unverified(hw_engine_t *eng, hw_flow_entry_t *f) {
    if (f->proto == HW_IPPROTO_TCP &&
        (f->tcp_state == HW_TCP_SYN_SENT || f->tcp_state == HW_TCP_SYN_RECV)) {
        if (eng->stats.syn_unverified_active > 0) {
            eng->stats.syn_unverified_active--;
        }
    }
}

/* =========================================================================
 * Stateless SipHash-2-4 SYN-Cookie Shield (H2)
 * ========================================================================= */

static uint8_t hw_quantize_mss(uint16_t mss) {
    static const uint16_t tbl[8] = {536, 1220, 1300, 1400, 1440, 1460, 1480, 8960};
    uint8_t best = 0;
    for (uint8_t i = 0; i < 8; ++i) {
        if (mss >= tbl[i]) best = i;
    }
    return best;
}

static uint32_t hw_syncookie_mac19(const hw_engine_t *eng,
                                   uint8_t c_family,
                                   const uint8_t c_src[16],
                                   const uint8_t c_dst[16],
                                   uint16_t sport,
                                   uint16_t dport,
                                   uint32_t client_isn,
                                   uint64_t full_epoch,
                                   uint8_t mss_idx,
                                   uint8_t ws_idx,
                                   uint8_t sack) {
    uint8_t msg[51];
    memcpy(msg, c_src, 16);
    memcpy(msg + 16, c_dst, 16);
    hw_wr16_be(msg + 32, sport);
    hw_wr16_be(msg + 34, dport);
    msg[36] = (uint8_t)(client_isn >> 24);
    msg[37] = (uint8_t)(client_isn >> 16);
    msg[38] = (uint8_t)(client_isn >> 8);
    msg[39] = (uint8_t)(client_isn & 0xFFU);
    msg[40] = c_family;
    /* Bind full 64-bit epoch into SipHash MAC to defeat 5-bit wraparound replay at +32 min */
    msg[41] = (uint8_t)(full_epoch >> 56);
    msg[42] = (uint8_t)(full_epoch >> 48);
    msg[43] = (uint8_t)(full_epoch >> 40);
    msg[44] = (uint8_t)(full_epoch >> 32);
    msg[45] = (uint8_t)(full_epoch >> 24);
    msg[46] = (uint8_t)(full_epoch >> 16);
    msg[47] = (uint8_t)(full_epoch >> 8);
    msg[48] = (uint8_t)(full_epoch & 0xFFU);
    msg[49] = (uint8_t)(((ws_idx & 0x0FU) << 4) | ((sack & 1U) << 3) | (mss_idx & 7U));
    msg[50] = 0xC0U; /* domain separation tag */

    /* Derive distinct cookie key from engine secret via XOR constant */
    uint64_t h = hw_siphash24(eng->key_k0 ^ 0xA5A55A5A1337C0DEULL,
                              eng->key_k1 ^ 0x5A5AA5A5DEADBEEFULL,
                              msg, sizeof(msg));
    return (uint32_t)(h & 0x7FFFFULL);
}

static uint32_t hw_compute_syncookie(const hw_engine_t *eng,
                                     uint8_t c_family,
                                     const uint8_t c_src[16],
                                     const uint8_t c_dst[16],
                                     uint16_t sport,
                                     uint16_t dport,
                                     uint32_t client_isn,
                                     uint64_t now_ns,
                                     uint8_t mss_idx,
                                     uint8_t ws_idx,
                                     uint8_t sack) {
    uint64_t full_epoch = now_ns / HW_SYN_EPOCH_NS;
    uint32_t epoch5 = (uint32_t)(full_epoch & 0x1FU);
    uint32_t mac19 = hw_syncookie_mac19(eng, c_family, c_src, c_dst, sport, dport,
                                        client_isn, full_epoch, mss_idx, ws_idx, sack);
    return (mac19 << 13) | (epoch5 << 8) | ((uint32_t)(sack & 1U) << 7) |
           ((uint32_t)(ws_idx & 0x0FU) << 3) | (uint32_t)(mss_idx & 7U);
}

static bool hw_verify_syncookie(const hw_engine_t *eng,
                                uint8_t c_family,
                                const uint8_t c_src[16],
                                const uint8_t c_dst[16],
                                uint16_t sport,
                                uint16_t dport,
                                uint32_t client_isn,
                                uint32_t cookie,
                                uint64_t now_ns,
                                uint8_t *out_ws_idx,
                                uint8_t *out_sack) {
    uint32_t mac19   = (cookie >> 13) & 0x7FFFFU;
    uint32_t epoch5  = (cookie >> 8)  & 0x1FU;
    uint8_t  sack    = (uint8_t)((cookie >> 7) & 1U);
    uint8_t  ws_idx  = (uint8_t)((cookie >> 3) & 0x0FU);
    uint8_t  mss_idx = (uint8_t)(cookie & 7U);

    uint64_t cur_full_epoch = now_ns / HW_SYN_EPOCH_NS;
    uint32_t cur_epoch = (uint32_t)(cur_full_epoch & 0x1FU);
    uint32_t prev_epoch = (cur_epoch - 1U) & 0x1FU;
    uint64_t expected_full_epoch = 0;

    if (epoch5 == cur_epoch) {
        expected_full_epoch = cur_full_epoch;
    } else if (epoch5 == prev_epoch && cur_full_epoch > 0ULL) {
        expected_full_epoch = cur_full_epoch - 1ULL;
    } else {
        return false;
    }

    uint32_t expected = hw_syncookie_mac19(eng, c_family, c_src, c_dst, sport, dport,
                                           client_isn, expected_full_epoch, mss_idx, ws_idx, sack);
    if (expected != mac19) {
        return false;
    }
    *out_ws_idx = ws_idx;
    *out_sack = sack;
    return true;
}

static bool hw_should_use_syncookie(hw_engine_t *eng, const hw_tuple_t *t,
                                    uint8_t dir, uint64_t now_ns) {
    if (eng->cfg_flags & HW_CFG_FORCE_SYNCOOKIE) return true;

    /* Update 1-second SYN rate window */
    if (eng->syn_window_start_ns == 0 || now_ns < eng->syn_window_start_ns ||
        (now_ns - eng->syn_window_start_ns) >= 1000000000ULL) {
        eng->syn_window_start_ns = now_ns;
        eng->syn_window_count = 1;
    } else {
        eng->syn_window_count++;
    }

    /* Engage on inbound SYN pressure or global unverified watermark */
    if (eng->stats.syn_unverified_active >= HW_SYN_HIGH_WATERMARK) {
        return true;
    }
    if ((dir & 1U) == HW_DIR_INGRESS && eng->syn_window_count >= HW_SYN_RATE_THRESHOLD) {
        return true;
    }

    /* Also engage per-bucket if all 4 ways are occupied by non-expired tier >= 1 flows */
    uint32_t bucket = (uint32_t)(t->hash & (HW_FLOW_BUCKETS - 1U));
    uint32_t base = bucket * HW_FLOW_WAYS;
    bool has_slot = false;
    for (uint32_t w = 0; w < HW_FLOW_WAYS; ++w) {
        const hw_flow_entry_t *f = &eng->flows[base + w];
        if (!f->in_use || hw_flow_is_expired(f, now_ns) || f->prio == HW_PRIO_SYN_UNVERIFIED) {
            has_slot = true;
            break;
        }
    }
    if (!has_slot) {
        return true;
    }
    return false;
}

/* =========================================================================
 * TTL Chaff Detection Helper
 * ========================================================================= */

static bool hw_check_ttl_chaff(hw_tcp_dir_t *d, uint8_t ttl) {
    if (!(d->flags & HW_DIRF_HAS_TTL)) {
        d->baseline_ttl = ttl;
        d->min_ttl = ttl;
        d->flags |= HW_DIRF_HAS_TTL;
        return false;
    }
    /* Track max observed TTL upward to defeat low-TTL initial-SYN baseline poisoning */
    if (ttl > d->baseline_ttl) {
        d->baseline_ttl = ttl;
    }
    /* Low absolute TTL expiry chaff (TTL <= 4) whenever peer arrived with TTL >= 8 */
    if (d->baseline_ttl >= 8U && ttl <= 4U) {
        return true;
    }
    /* Severe sudden drop (>= 16 hops below max observed baseline) */
    if (d->baseline_ttl >= 20U && (uint32_t)ttl + 16U <= (uint32_t)d->baseline_ttl) {
        return true;
    }
    if (ttl < d->min_ttl) {
        d->min_ttl = ttl;
    }
    return false;
}

/* =========================================================================
 * TCP Options Parser (Bounded, Anti-MD5-Chaff, RFC 7323, Anti-Duplicate)
 * ========================================================================= */

typedef struct hw_tcp_opts {
    uint16_t mss;
    uint8_t  wscale;
    uint8_t  has_mss;
    uint8_t  has_wscale;
    uint8_t  has_sack_perm;
    uint8_t  has_ts;
    uint8_t  has_md5;
    uint8_t  has_tfo;
    uint8_t  has_tfo_cookie;
    uint32_t ts_val;
    uint32_t ts_ecr;
} hw_tcp_opts_t;

static bool hw_parse_tcp_opts(const uint8_t *tcp, uint32_t doff, hw_tcp_opts_t *o) {
    memset(o, 0, sizeof(*o));
    o->mss = 1460;
    uint32_t off = 20;
    while (off < doff) {
        uint8_t kind = tcp[off];
        if (kind == 0U) {
            break; /* EOL */
        }
        if (kind == 1U) {
            off += 1U; /* NOP */
            continue;
        }
        if (off + 1U >= doff) {
            return false; /* Truncated option */
        }
        uint8_t olen = tcp[off + 1U];
        if (olen < 2U || off + olen > doff) {
            return false; /* Invalid/overflow option length */
        }
        switch (kind) {
            case 2U: /* MSS (singleton) */
                if (olen != 4U || o->has_mss) return false;
                o->mss = hw_rd16_be(tcp + off + 2U);
                o->has_mss = 1;
                break;
            case 3U: /* Window Scale (RFC 7323, singleton) */
                if (olen != 3U || o->has_wscale) return false;
                o->wscale = tcp[off + 2U] > 14U ? 14U : tcp[off + 2U];
                o->has_wscale = 1;
                break;
            case 4U: /* SACK Permitted (singleton) */
                if (olen != 2U || o->has_sack_perm) return false;
                o->has_sack_perm = 1;
                break;
            case 8U: /* Timestamps (RFC 7323, singleton — reject duplicate TS confusion) */
                if (olen != 10U || o->has_ts) return false;
                o->ts_val = hw_rd32_be(tcp + off + 2U);
                o->ts_ecr = hw_rd32_be(tcp + off + 6U);
                o->has_ts = 1;
                break;
            case 19U: /* TCP-MD5 Signature (singleton) */
                if (olen != 18U || o->has_md5) return false;
                o->has_md5 = 1;
                break;
            case 34U: /* TCP Fast Open (RFC 7413: len=2 cookie req or 6..18 even cookie) */
                if (o->has_tfo || olen > 18U || (olen > 2U && (olen < 6U || (olen & 1U) != 0U))) {
                    return false;
                }
                o->has_tfo = 1;
                if (olen >= 6U) {
                    o->has_tfo_cookie = 1;
                }
                break;
            default:
                break;
        }
        off += olen;
    }
    return true;
}

/* =========================================================================
 * Verdict Builders
 * ========================================================================= */

static hw_verdict_t hw_make_drop(hw_engine_t *eng, uint16_t reason, uint8_t vflags) {
    eng->stats.pkts_dropped++;
    hw_verdict_t v;
    memset(&v, 0, sizeof(v));
    v.action = HW_ACT_DROP;
    v.reason = reason;
    v.vflags = vflags;
    v.flow_idx = UINT32_MAX;
    return v;
}

static hw_verdict_t hw_make_pass(hw_engine_t *eng, uint16_t reason, uint8_t vflags,
                                 uint32_t flow_idx, uint64_t flow_hash,
                                 uint8_t tcp_state, uint8_t prio) {
    eng->stats.pkts_passed++;
    hw_verdict_t v;
    memset(&v, 0, sizeof(v));
    v.action = HW_ACT_PASS;
    v.reason = reason;
    v.vflags = vflags;
    v.flow_idx = flow_idx;
    v.flow_hash = flow_hash;
    v.tcp_state = tcp_state;
    v.prio_tier = prio;
    if (prio == HW_PRIO_PINNED) v.vflags |= HW_VFLAG_PINNED;
    return v;
}

/* =========================================================================
 * Strict RFC 793 / 5961 / 7323 11-State TCP Engine (H1 + H2)
 * ========================================================================= */

static hw_verdict_t hw_process_tcp(hw_engine_t *eng,
                                   uint8_t wire_family,
                                   const uint8_t wire_src[16],
                                   const uint8_t wire_dst[16],
                                   uint8_t ttl,
                                   const uint8_t *tcp,
                                   uint32_t l4_len,
                                   uint64_t now_ns,
                                   uint8_t dir,
                                   uint8_t pin_priority,
                                   uint8_t base_vflags) {
    if (l4_len < 20U) {
        return hw_make_drop(eng, HW_REASON_TCP_BAD_OFFSET, base_vflags);
    }

    uint32_t doff = ((uint32_t)(tcp[12] >> 4)) * 4U;
    if (doff < 20U || doff > l4_len) {
        return hw_make_drop(eng, HW_REASON_TCP_BAD_OFFSET, base_vflags);
    }

    uint16_t sport = hw_rd16_be(tcp);
    uint16_t dport = hw_rd16_be(tcp + 2U);
    if (sport == 0U || dport == 0U) {
        return hw_make_drop(eng, HW_REASON_TCP_BAD_PORT, base_vflags);
    }

    /* Reject LAND attack (identical src & dst IP and port) */
    if (sport == dport &&
        ((wire_family == HW_AF_INET && memcmp(wire_src, wire_dst, 4) == 0) ||
         (wire_family == HW_AF_INET6 && memcmp(wire_src, wire_dst, 16) == 0))) {
        return hw_make_drop(eng, HW_REASON_TCP_BAD_PORT, base_vflags);
    }

    /* TCP Checksum verification (Ptacek & Newsham bad-checksum chaff guard) */
    if (eng->cfg_flags & HW_CFG_STRICT_L4_CSUM) {
        if (!hw_verify_l4_csum(wire_family, wire_src, wire_dst, HW_IPPROTO_TCP, tcp, l4_len)) {
            eng->stats.tcp_bad_checksum++;
            return hw_make_drop(eng, HW_REASON_TCP_BAD_CHECKSUM, base_vflags);
        }
    }

    uint32_t seq = hw_rd32_be(tcp + 4U);
    uint32_t ack = hw_rd32_be(tcp + 8U);
    uint8_t  raw_flags = tcp[13];
    uint8_t  f = raw_flags & 0x3FU;
    uint16_t win = hw_rd16_be(tcp + 14U);
    uint16_t urg_ptr = hw_rd16_be(tcp + 18U);
    uint32_t payload_len = l4_len - doff;
    const uint8_t *payload = tcp + doff;

    /* Strict illegal TCP flag combinations + RFC 6093 URG pointer bounds */
    bool bad_flags = false;
    if (f == 0U) bad_flags = true;                                            /* NULL */
    else if ((f & HW_TH_SYN) && (f & HW_TH_FIN)) bad_flags = true;            /* SYN|FIN */
    else if ((f & HW_TH_SYN) && (f & HW_TH_RST)) bad_flags = true;            /* SYN|RST */
    else if ((f & HW_TH_FIN) && (f & HW_TH_RST)) bad_flags = true;            /* FIN|RST */
    else if ((f & HW_TH_FIN) && !(f & HW_TH_ACK)) bad_flags = true;           /* FIN w/o ACK (incl. XMAS) */
    else if ((f & HW_TH_URG) && !(f & HW_TH_ACK)) bad_flags = true;           /* URG w/o ACK */
    else if ((f & HW_TH_URG) && (urg_ptr == 0U || (uint32_t)urg_ptr > payload_len)) bad_flags = true; /* OOB/zero URG ptr */
    else if ((f & HW_TH_PSH) && !(f & HW_TH_ACK)) bad_flags = true;           /* PSH w/o ACK */
    else if ((f & HW_TH_SYN) && (f & (HW_TH_URG | HW_TH_PSH))) bad_flags = true;
    else if ((f & HW_TH_RST) && payload_len > 0U) bad_flags = true;           /* RST with payload */

    if (bad_flags) {
        eng->stats.tcp_bad_flags++;
        return hw_make_drop(eng, HW_REASON_TCP_BAD_FLAGS, base_vflags);
    }

    /* Parse TCP options safely */
    hw_tcp_opts_t opts;
    if (!hw_parse_tcp_opts(tcp, doff, &opts)) {
        return hw_make_drop(eng, HW_REASON_TCP_BAD_OPTIONS, base_vflags);
    }

    /* Geneva SYN-with-unexpected-data guard (RFC 7413: pure SYN data requires valid TFO cookie; SYN+ACK checked with flow state) */
    if ((f & HW_TH_SYN) && !(f & HW_TH_ACK) && payload_len > 0U && !opts.has_tfo_cookie) {
        return hw_make_drop(eng, HW_REASON_TCP_SYN_DATA, base_vflags);
    }

    /* Build canonical 5-tuple & SipHash-2-4 */
    hw_tuple_t tup;
    hw_make_tuple(eng, wire_family, wire_src, wire_dst, sport, dport, HW_IPPROTO_TCP, &tup);
    if (tup.mapped_v4) base_vflags |= HW_VFLAG_IPV4_MAPPED_V6;

    uint8_t c_src[16], c_dst[16], c_fam = 0, c_map = 0;
    hw_canonicalize_ip(wire_family, wire_src, wire_dst, &c_fam, c_src, c_dst, &c_map);

    uint8_t clamped_pin = pin_priority > HW_PRIO_PINNED ? HW_PRIO_PINNED : pin_priority;
    uint32_t fidx = hw_flow_lookup(eng, &tup);

    /* Reap expired existing flow */
    if (fidx != UINT32_MAX && hw_flow_is_expired(&eng->flows[fidx], now_ns)) {
        hw_flow_release_slot(eng, fidx, false);
        fidx = UINT32_MAX;
    }

    /* =====================================================================
     * Case 1: No Active Flow Entry
     * ===================================================================== */
    if (fidx == UINT32_MAX) {
        /* 1A. Pure SYN -> New handshake or Stateless SYN-Cookie Challenge */
        if ((f & (HW_TH_SYN | HW_TH_ACK | HW_TH_RST | HW_TH_FIN)) == HW_TH_SYN) {
            if (clamped_pin < HW_PRIO_PINNED && hw_should_use_syncookie(eng, &tup, dir, now_ns)) {
                uint8_t mss_idx = hw_quantize_mss(opts.mss);
                uint8_t ws_idx  = opts.has_wscale ? opts.wscale : 15U;
                uint32_t cookie = hw_compute_syncookie(eng, c_fam, c_src, c_dst, sport, dport,
                                                       seq, now_ns, mss_idx, ws_idx,
                                                       opts.has_sack_perm);
                eng->syncookie_ever_issued = 1;
                eng->syncookie_last_ns = now_ns;
                eng->stats.syncookies_issued++;
                eng->stats.pkts_syn_cookie_challenge++;

                hw_verdict_t v;
                memset(&v, 0, sizeof(v));
                v.action = HW_ACT_SYN_COOKIE_CHALLENGE;
                v.tcp_state = HW_TCP_LISTEN;
                v.prio_tier = HW_PRIO_SYN_UNVERIFIED;
                v.vflags = (uint8_t)(base_vflags | HW_VFLAG_SYNCOOKIE_MODE);
                v.reason = HW_REASON_SYNCOOKIE_CHALLENGE;
                v.cookie_seq = cookie;
                v.flow_idx = UINT32_MAX;
                v.flow_hash = tup.hash;
                return v;
            }

            uint8_t init_prio = clamped_pin > HW_PRIO_SYN_UNVERIFIED ? clamped_pin : HW_PRIO_SYN_UNVERIFIED;
            fidx = hw_flow_alloc(eng, &tup, init_prio, now_ns);
            if (fidx == UINT32_MAX) {
                /* Bucket full of higher-tier flows: fallback to SYN-cookie */
                uint8_t mss_idx = hw_quantize_mss(opts.mss);
                uint8_t ws_idx  = opts.has_wscale ? opts.wscale : 15U;
                uint32_t cookie = hw_compute_syncookie(eng, c_fam, c_src, c_dst, sport, dport,
                                                       seq, now_ns, mss_idx, ws_idx,
                                                       opts.has_sack_perm);
                eng->syncookie_ever_issued = 1;
                eng->syncookie_last_ns = now_ns;
                eng->stats.syncookies_issued++;
                eng->stats.pkts_syn_cookie_challenge++;

                hw_verdict_t v;
                memset(&v, 0, sizeof(v));
                v.action = HW_ACT_SYN_COOKIE_CHALLENGE;
                v.tcp_state = HW_TCP_LISTEN;
                v.prio_tier = HW_PRIO_SYN_UNVERIFIED;
                v.vflags = (uint8_t)(base_vflags | HW_VFLAG_SYNCOOKIE_MODE);
                v.reason = HW_REASON_SYNCOOKIE_CHALLENGE;
                v.cookie_seq = cookie;
                v.flow_idx = UINT32_MAX;
                v.flow_hash = tup.hash;
                return v;
            }

            hw_flow_entry_t *flow = &eng->flows[fidx];
            flow->tcp_state = ((dir & 1U) == HW_DIR_EGRESS) ? HW_TCP_SYN_SENT : HW_TCP_SYN_RECV;
            flow->orig_dir = dir & 1U;
            eng->stats.syn_unverified_active++;

            if (opts.has_md5) flow->flags |= HW_FLF_MD5_OK;
            if (opts.has_tfo_cookie) flow->flags |= HW_FLF_TFO_OK;
            flow->orig.seq_nxt = seq + 1U + payload_len;
            flow->orig.ack_una = seq;
            flow->orig.win_eff = win; /* RFC 7323: SYN window is never scaled */
            flow->orig.max_win = win;
            flow->orig.baseline_ttl = ttl;
            flow->orig.min_ttl = ttl;
            flow->orig.flags |= HW_DIRF_HAS_TTL;
            if (opts.has_wscale) {
                flow->orig.wscale = opts.wscale;
                flow->orig.flags |= HW_DIRF_WSCALE_SENT;
            }
            if (opts.has_ts) {
                flow->orig.ts_recent = opts.ts_val;
                flow->orig.flags |= HW_DIRF_TS_OK;
            }
            if (opts.has_sack_perm) flow->orig.flags |= HW_DIRF_SACK_OK;
            if (payload_len > 0U) {
                (void)hw_ovl_check_and_record(eng, flow, fidx, 1, seq + 1U, payload, payload_len, now_ns);
            }

            flow->pkts_orig = 1;
            flow->bytes_orig = l4_len;
            return hw_make_pass(eng, HW_REASON_OK, base_vflags, fidx, tup.hash,
                                flow->tcp_state, flow->prio);
        }

        /* 1B. Pure ACK (or ACK+PSH) -> Check Stateless SYN-Cookie Promotion! */
        if ((f & (HW_TH_SYN | HW_TH_RST | HW_TH_FIN | HW_TH_ACK)) == HW_TH_ACK &&
            eng->syncookie_ever_issued) {
            uint8_t ws_idx = 15U, sack = 0;
            uint32_t client_isn = seq - 1U;
            uint32_t cookie_val = ack - 1U;
            if (hw_verify_syncookie(eng, c_fam, c_src, c_dst, sport, dport,
                                    client_isn, cookie_val, now_ns, &ws_idx, &sack)) {
                uint8_t est_prio = clamped_pin > HW_PRIO_ESTABLISHED ? clamped_pin : HW_PRIO_ESTABLISHED;
                fidx = hw_flow_alloc(eng, &tup, est_prio, now_ns);
                if (fidx == UINT32_MAX) {
                    eng->stats.table_pressure_drops++;
                    return hw_make_drop(eng, HW_REASON_TABLE_PRESSURE, base_vflags);
                }

                hw_flow_entry_t *flow = &eng->flows[fidx];
                flow->tcp_state = HW_TCP_ESTABLISHED;
                flow->flags |= HW_FLF_SYNACK_SEEN | HW_FLF_BIDIR;
                flow->orig_dir = dir & 1U;

                uint8_t wscale = (ws_idx <= 14U) ? ws_idx : 0U;
                if (ws_idx <= 14U) {
                    flow->flags |= HW_FLF_WSCALE_ACTIVE;
                    flow->orig.wscale = wscale;
                    flow->repl.wscale = wscale;
                }
                if (sack) {
                    flow->orig.flags |= HW_DIRF_SACK_OK;
                    flow->repl.flags |= HW_DIRF_SACK_OK;
                }

                flow->orig.seq_nxt = seq + payload_len;
                flow->orig.ack_una = seq;
                flow->orig.win_eff = (uint32_t)win << flow->orig.wscale;
                flow->orig.max_win = flow->orig.win_eff > 65535U ? flow->orig.win_eff : 65535U;
                flow->orig.baseline_ttl = ttl;
                flow->orig.min_ttl = ttl;
                flow->orig.flags |= HW_DIRF_HAS_TTL;

                flow->repl.seq_nxt = ack;
                flow->repl.ack_una = ack;
                flow->repl.win_eff = 65535U << flow->repl.wscale;
                flow->repl.max_win = flow->repl.win_eff;

                if (opts.has_ts) {
                    flow->orig.ts_recent = opts.ts_val;
                    flow->orig.flags |= HW_DIRF_TS_OK;
                }
                if (payload_len > 0U) {
                    (void)hw_ovl_check_and_record(eng, flow, fidx, 1, seq, payload, payload_len, now_ns);
                }
                flow->pkts_orig = 1;
                flow->bytes_orig = l4_len;
                eng->stats.syncookies_validated++;

                return hw_make_pass(eng, HW_REASON_SYNCOOKIE_PROMOTED,
                                    (uint8_t)(base_vflags | HW_VFLAG_SYNCOOKIE_MODE),
                                    fidx, tup.hash, flow->tcp_state, flow->prio);
            }
            eng->stats.syncookies_rejected++;
            return hw_make_drop(eng, HW_REASON_SYNCOOKIE_INVALID, base_vflags);
        }

        /* Unsolicited non-SYN packet without flow state */
        return hw_make_drop(eng, HW_REASON_TCP_NO_STATE, base_vflags);
    }

    /* =====================================================================
     * Case 2: Existing Flow Entry
     * ===================================================================== */
    hw_flow_entry_t *flow = &eng->flows[fidx];
    uint8_t is_orig = (tup.src_is_a == flow->orig_is_a) ? 1U : 0U;
    hw_tcp_dir_t *snd = is_orig ? &flow->orig : &flow->repl;
    hw_tcp_dir_t *rcv = is_orig ? &flow->repl : &flow->orig;

    /* TCP-MD5 Option Chaff Guard (Geneva / Ptacek-Newsham) */
    if (opts.has_md5 && !(flow->flags & HW_FLF_MD5_OK)) {
        eng->stats.tcp_md5_chaff++;
        return hw_make_drop(eng, HW_REASON_TCP_MD5_CHAFF, base_vflags);
    }

    /* TTL-Manipulation Chaff Guard */
    if (hw_check_ttl_chaff(snd, ttl)) {
        eng->stats.tcp_ttl_chaff++;
        return hw_make_drop(eng, HW_REASON_TTL_CHAFF, base_vflags);
    }

    /* Apply pin upgrade if caller pinned this packet's flow */
    if (clamped_pin > flow->prio) {
        hw_flow_set_prio(eng, flow, clamped_pin);
    }

    /* ----- State: CLOSED ----- */
    if (flow->tcp_state == HW_TCP_CLOSED) {
        /* Allow clean fresh SYN to reuse closed slot */
        if ((f & (HW_TH_SYN | HW_TH_ACK | HW_TH_RST | HW_TH_FIN)) == HW_TH_SYN) {
            hw_flow_release_slot(eng, fidx, false);
            return hw_process_tcp(eng, wire_family, wire_src, wire_dst, ttl,
                                  tcp, l4_len, now_ns, dir, pin_priority, base_vflags);
        }
        return hw_make_drop(eng, HW_REASON_TCP_STATE_VIOLATION, base_vflags);
    }

    /* ----- States: SYN_SENT / SYN_RECV ----- */
    if (flow->tcp_state == HW_TCP_SYN_SENT || flow->tcp_state == HW_TCP_SYN_RECV) {
        /* Retransmitted initial SYN from initiator */
        if (is_orig && (f & (HW_TH_SYN | HW_TH_ACK | HW_TH_RST | HW_TH_FIN)) == HW_TH_SYN) {
            if (seq == flow->orig.ack_una) {
                flow->last_seen_ns = now_ns;
                flow->pkts_orig++;
                eng->stats.tcp_benign_retrans++;
                return hw_make_pass(eng, HW_REASON_BENIGN_RETRANS,
                                    (uint8_t)(base_vflags | HW_VFLAG_BENIGN_RETRANS),
                                    fidx, tup.hash, flow->tcp_state, flow->prio);
            }
            /* Geneva split-SYN / ISN change attack */
            flow->flags |= HW_FLF_DESYNC;
            return hw_make_drop(eng, HW_REASON_TCP_DESYNC, base_vflags);
        }

        /* Simultaneous Open: responder sends pure SYN (RFC 793) */
        if (!is_orig && (f & (HW_TH_SYN | HW_TH_ACK | HW_TH_RST | HW_TH_FIN)) == HW_TH_SYN &&
            !(flow->flags & HW_FLF_SYNACK_SEEN)) {
            flow->tcp_state = HW_TCP_SYN_RECV;
            flow->flags |= HW_FLF_SIMUL_OPEN;
            flow->repl.seq_nxt = seq + 1U;
            flow->repl.ack_una = seq;
            flow->repl.win_eff = win;
            flow->repl.max_win = win;
            if (opts.has_wscale) {
                flow->repl.wscale = opts.wscale;
                flow->repl.flags |= HW_DIRF_WSCALE_SENT;
            }
            if (opts.has_ts) {
                flow->repl.ts_recent = opts.ts_val;
                flow->repl.flags |= HW_DIRF_TS_OK;
            }
            flow->last_seen_ns = now_ns;
            flow->pkts_repl++;
            return hw_make_pass(eng, HW_REASON_OK, base_vflags, fidx, tup.hash,
                                flow->tcp_state, flow->prio);
        }

        /* Responder SYN+ACK */
        if (!is_orig && (f & (HW_TH_SYN | HW_TH_ACK | HW_TH_RST | HW_TH_FIN)) == (HW_TH_SYN | HW_TH_ACK)) {
            /* RFC 7413: SYN+ACK may carry data ONLY if TFO cookie was negotiated on SYN (or SYN+ACK) */
            if (payload_len > 0U && !(flow->flags & HW_FLF_TFO_OK) && !opts.has_tfo_cookie) {
                return hw_make_drop(eng, HW_REASON_TCP_SYN_DATA, base_vflags);
            }
            if (ack != flow->orig.seq_nxt) {
                return hw_make_drop(eng, HW_REASON_TCP_BAD_ACK, base_vflags);
            }
            if (flow->flags & HW_FLF_SYNACK_SEEN) {
                if (seq == flow->repl.ack_una) {
                    flow->last_seen_ns = now_ns;
                    flow->pkts_repl++;
                    eng->stats.tcp_benign_retrans++;
                    return hw_make_pass(eng, HW_REASON_BENIGN_RETRANS,
                                        (uint8_t)(base_vflags | HW_VFLAG_BENIGN_RETRANS),
                                        fidx, tup.hash, flow->tcp_state, flow->prio);
                }
                return hw_make_drop(eng, HW_REASON_TCP_DESYNC, base_vflags);
            }

            flow->flags |= HW_FLF_SYNACK_SEEN;
            flow->tcp_state = HW_TCP_SYN_RECV;
            flow->orig.ack_una = ack;
            flow->repl.seq_nxt = seq + 1U + payload_len;
            flow->repl.ack_una = seq;
            flow->repl.win_eff = win; /* SYN+ACK window is never scaled */
            flow->repl.max_win = win;
            if (opts.has_wscale && (flow->orig.flags & HW_DIRF_WSCALE_SENT)) {
                flow->repl.wscale = opts.wscale;
                flow->repl.flags |= HW_DIRF_WSCALE_SENT;
                flow->flags |= HW_FLF_WSCALE_ACTIVE;
            } else {
                /* RFC 7323 §2.2: disable scaling on BOTH sides if either omitted it */
                flow->orig.wscale = 0;
                flow->repl.wscale = 0;
            }
            if (opts.has_ts && (flow->orig.flags & HW_DIRF_TS_OK)) {
                flow->repl.ts_recent = opts.ts_val;
                flow->repl.flags |= HW_DIRF_TS_OK;
                flow->flags |= HW_FLF_TS_ACTIVE;
            } else {
                /* RFC 7323 §3.2: disable TS on BOTH sides unless negotiated in SYN & SYN-ACK */
                flow->orig.flags &= (uint8_t)~HW_DIRF_TS_OK;
                flow->repl.flags &= (uint8_t)~HW_DIRF_TS_OK;
            }
            if (opts.has_sack_perm) flow->repl.flags |= HW_DIRF_SACK_OK;
            if (payload_len > 0U) {
                (void)hw_ovl_check_and_record(eng, flow, fidx, 0, seq + 1U, payload, payload_len, now_ns);
            }

            flow->last_seen_ns = now_ns;
            flow->pkts_repl++;
            flow->bytes_repl += l4_len;
            return hw_make_pass(eng, HW_REASON_OK, base_vflags, fidx, tup.hash,
                                flow->tcp_state, flow->prio);
        }

        /* Simultaneous Open completion: initiator sends SYN+ACK */
        if (is_orig && (flow->flags & HW_FLF_SIMUL_OPEN) &&
            (f & (HW_TH_SYN | HW_TH_ACK | HW_TH_RST | HW_TH_FIN)) == (HW_TH_SYN | HW_TH_ACK)) {
            if (payload_len > 0U && !(flow->flags & HW_FLF_TFO_OK) && !opts.has_tfo_cookie) {
                return hw_make_drop(eng, HW_REASON_TCP_SYN_DATA, base_vflags);
            }
            if (ack != flow->repl.seq_nxt) {
                return hw_make_drop(eng, HW_REASON_TCP_BAD_ACK, base_vflags);
            }
            hw_flow_leave_syn_unverified(eng, flow);
            flow->tcp_state = HW_TCP_ESTABLISHED;
            flow->flags |= HW_FLF_SYNACK_SEEN | HW_FLF_BIDIR;
            if ((flow->orig.flags & HW_DIRF_TS_OK) && (flow->repl.flags & HW_DIRF_TS_OK)) {
                flow->flags |= HW_FLF_TS_ACTIVE;
            }
            flow->repl.ack_una = ack;
            hw_flow_set_prio(eng, flow, HW_PRIO_ESTABLISHED);
            flow->last_seen_ns = now_ns;
            flow->pkts_orig++;
            return hw_make_pass(eng, HW_REASON_OK, base_vflags, fidx, tup.hash,
                                flow->tcp_state, flow->prio);
        }

        /* Valid RST during handshake (RFC 793 §3.4 / RFC 5961 §3.2) */
        if (f & HW_TH_RST) {
            bool valid_rst = false;
            if (!is_orig && !(flow->flags & HW_FLF_SYNACK_SEEN) &&
                (f & HW_TH_ACK) && ack == flow->orig.seq_nxt) {
                valid_rst = true; /* Port-closed RST before responder ISN is established */
            } else if (is_orig && seq == flow->orig.seq_nxt) {
                valid_rst = true;
            } else if (!is_orig && (flow->flags & HW_FLF_SYNACK_SEEN) && seq == flow->repl.seq_nxt) {
                valid_rst = true; /* Post-SYN-ACK responder RST MUST match exact repl.seq_nxt */
            }
            if (!valid_rst) {
                eng->stats.tcp_rfc5961_rst_blocked++;
                flow->challenge_acks++;
                return hw_make_drop(eng, HW_REASON_RFC5961_RST_INJECT, base_vflags);
            }
            hw_flow_leave_syn_unverified(eng, flow);
            flow->tcp_state = HW_TCP_CLOSED;
            flow->last_seen_ns = now_ns;
            return hw_make_pass(eng, HW_REASON_OK, base_vflags, fidx, tup.hash,
                                flow->tcp_state, flow->prio);
        }

        /* Completing 3-way handshake ACK from initiator */
        if (is_orig && (flow->flags & HW_FLF_SYNACK_SEEN) && (f & HW_TH_ACK) && !(f & HW_TH_SYN)) {
            if (ack != flow->repl.seq_nxt) {
                return hw_make_drop(eng, HW_REASON_TCP_BAD_ACK, base_vflags);
            }
            if (seq != flow->orig.seq_nxt) {
                return hw_make_drop(eng, HW_REASON_TCP_OUT_OF_WINDOW, base_vflags);
            }
            /* Strict RFC 7323 PAWS check on completing ACK (cannot strip TS once negotiated!) */
            if (flow->flags & HW_FLF_TS_ACTIVE) {
                if (!opts.has_ts || seq_lt(opts.ts_val, flow->orig.ts_recent)) {
                    eng->stats.tcp_paws_failed++;
                    return hw_make_drop(eng, HW_REASON_TCP_PAWS_FAIL, base_vflags);
                }
                flow->orig.ts_recent = opts.ts_val;
            }

            hw_flow_leave_syn_unverified(eng, flow);
            flow->tcp_state = HW_TCP_ESTABLISHED;
            flow->flags |= HW_FLF_BIDIR;
            hw_flow_set_prio(eng, flow, HW_PRIO_ESTABLISHED);
            flow->repl.ack_una = ack;
            flow->orig.win_eff = (uint32_t)win << flow->orig.wscale;
            if (flow->orig.win_eff > flow->orig.max_win) {
                flow->orig.max_win = flow->orig.win_eff;
            }

            if (payload_len > 0U) {
                int ovl = hw_ovl_check_and_record(eng, flow, fidx, 1, seq, payload, payload_len, now_ns);
                if (ovl < 0) {
                    eng->stats.tcp_overlap_conflicts++;
                    flow->overlap_conflicts++;
                    return hw_make_drop(eng, HW_REASON_TCP_OVERLAP_CONFLICT, base_vflags);
                }
                flow->orig.seq_nxt = seq + payload_len;
            }
            if (f & HW_TH_FIN) {
                flow->orig.seq_nxt += 1U;
                flow->orig.flags |= HW_DIRF_FIN_SENT;
                flow->tcp_state = HW_TCP_FIN_WAIT_1;
            }
            flow->last_seen_ns = now_ns;
            flow->pkts_orig++;
            flow->bytes_orig += l4_len;
            return hw_make_pass(eng, HW_REASON_OK, base_vflags, fidx, tup.hash,
                                flow->tcp_state, flow->prio);
        }

        /* Anything else before 3-way handshake completes is illegal (e.g. data before SYN+ACK) */
        return hw_make_drop(eng, HW_REASON_TCP_STATE_VIOLATION, base_vflags);
    }

    /* =====================================================================
     * States: ESTABLISHED / FIN_WAIT_1 / FIN_WAIT_2 / CLOSE_WAIT /
     *         CLOSING / LAST_ACK / TIME_WAIT
     * ===================================================================== */

    /* 1. Strict PAWS Check (RFC 7323 §3.2 & §5.5) on all non-RST segments */
    if (!(f & HW_TH_RST) && (flow->flags & HW_FLF_TS_ACTIVE)) {
        if (!opts.has_ts) {
            /* Stripping TCP Timestamps on a TS-negotiated flow bypasses PAWS -> HARD DROP */
            eng->stats.tcp_paws_failed++;
            return hw_make_drop(eng, HW_REASON_TCP_PAWS_FAIL, base_vflags);
        }
        bool idle_wrap = (now_ns > flow->last_seen_ns) &&
                         ((now_ns - flow->last_seen_ns) > HW_PAWS_IDLE_WRAP_NS);
        if (!idle_wrap && seq_lt(opts.ts_val, snd->ts_recent)) {
            eng->stats.tcp_paws_failed++;
            return hw_make_drop(eng, HW_REASON_TCP_PAWS_FAIL, base_vflags);
        }
    } else if (!(f & HW_TH_RST) && opts.has_ts && (snd->flags & HW_DIRF_TS_OK)) {
        /* Fallback for SYN-cookie promoted flows where only one side's TS was observed */
        bool idle_wrap = (now_ns > flow->last_seen_ns) &&
                         ((now_ns - flow->last_seen_ns) > HW_PAWS_IDLE_WRAP_NS);
        if (!idle_wrap && seq_lt(opts.ts_val, snd->ts_recent)) {
            eng->stats.tcp_paws_failed++;
            return hw_make_drop(eng, HW_REASON_TCP_PAWS_FAIL, base_vflags);
        }
    }

    /* 2. RFC 5961 §3.2 Blind RST Guard */
    if (f & HW_TH_RST) {
        if (seq == snd->seq_nxt) {
            flow->tcp_state = HW_TCP_CLOSED;
            flow->last_seen_ns = now_ns;
            return hw_make_pass(eng, HW_REASON_OK, base_vflags, fidx, tup.hash,
                                flow->tcp_state, flow->prio);
        }
        /* Non-exact RST (in-window or out-of-window): NEVER tear down flow! */
        eng->stats.tcp_rfc5961_rst_blocked++;
        flow->challenge_acks++;
        return hw_make_drop(eng, HW_REASON_RFC5961_RST_INJECT, base_vflags);
    }

    /* 3. RFC 5961 §4.2 Blind SYN Guard */
    if (f & HW_TH_SYN) {
        if (flow->tcp_state == HW_TCP_TIME_WAIT && !(f & HW_TH_ACK) && seq_gt(seq, snd->seq_nxt)) {
            /* RFC 1122 legitimate TIME_WAIT reopen with higher ISN */
            hw_flow_release_slot(eng, fidx, false);
            return hw_process_tcp(eng, wire_family, wire_src, wire_dst, ttl,
                                  tcp, l4_len, now_ns, dir, pin_priority, base_vflags);
        }
        flow->challenge_acks++;
        return hw_make_drop(eng, HW_REASON_RFC5961_SYN_INJECT, base_vflags);
    }

    /* 4. ACK Flag Required */
    if (!(f & HW_TH_ACK)) {
        eng->stats.tcp_bad_flags++;
        return hw_make_drop(eng, HW_REASON_TCP_BAD_FLAGS, base_vflags);
    }

    /* 5. RFC 5961 §5.2 Blind Data / ACK Bounds */
    if (seq_gt(ack, rcv->seq_nxt)) {
        return hw_make_drop(eng, HW_REASON_TCP_BAD_ACK, base_vflags);
    }
    uint32_t max_snd_wnd = rcv->max_win > 65535U ? rcv->max_win : 65535U;
    if (max_snd_wnd > 0x3FFFFFFFU) max_snd_wnd = 0x3FFFFFFFU;
    if (seq_lt(ack, rcv->ack_una - max_snd_wnd)) {
        flow->challenge_acks++;
        return hw_make_drop(eng, HW_REASON_TCP_BAD_ACK, base_vflags);
    }

    /* 6. Receive Window, RFC 1122 Keepalive, Post-FIN & Zero-Window Probe (ZWP) Checks */
    uint32_t peer_win = rcv->win_eff;
    /* Strict RFC 1122 §4.2.3.6 keepalive: ONLY on idle stream (seq_nxt == ack_una) at ack_una - 1 */
    bool is_keepalive = (snd->seq_nxt == snd->ack_una) &&
                        (seq == snd->ack_una - 1U) &&
                        (payload_len == 0U || (payload_len == 1U && payload[0] == 0U));

    /* RFC 793 Post-FIN Guard: direction that already sent FIN MUST NOT send new data past FIN */
    if ((snd->flags & HW_DIRF_FIN_SENT) && !is_keepalive) {
        uint32_t fin_seq = snd->seq_nxt - 1U;
        if (payload_len > 0U && seq_gt(seq + payload_len, fin_seq)) {
            return hw_make_drop(eng, HW_REASON_TCP_STATE_VIOLATION, base_vflags);
        }
        if ((f & HW_TH_FIN) && (seq + payload_len) != fin_seq) {
            return hw_make_drop(eng, HW_REASON_TCP_STATE_VIOLATION, base_vflags);
        }
    }

    if (peer_win == 0U && payload_len > 0U && !is_keepalive) {
        if (payload_len > 1U || seq != snd->seq_nxt) {
            return hw_make_drop(eng, HW_REASON_TCP_ZWP_ABUSE, base_vflags);
        }
        if (snd->zwp_count >= 16U) {
            return hw_make_drop(eng, HW_REASON_TCP_ZWP_ABUSE, base_vflags);
        }
        snd->zwp_count++;
    } else if (peer_win > 0U) {
        snd->zwp_count = 0;
    }

    /* Sequence upper bound: ENTIRE segment [seq, seq + payload_len) must fit in peer receive window */
    uint32_t eff_upper_win = peer_win > 0U ? peer_win : 1U;
    uint32_t win_right = snd->ack_una + eff_upper_win;
    if (payload_len > 0U && !is_keepalive) {
        uint32_t pay_end = seq + payload_len;
        if (seq_geq(seq, win_right) || seq_gt(pay_end, win_right)) {
            return hw_make_drop(eng, HW_REASON_TCP_OUT_OF_WINDOW, base_vflags);
        }
        /* Far-behind out-of-window sequence (outside 64 KiB overlap history & ack_una) */
        if (seq_lt(seq, snd->ack_una) && seq_lt(seq, snd->seq_nxt - HW_OVL_WIDE_WINDOW)) {
            return hw_make_drop(eng, HW_REASON_TCP_OUT_OF_WINDOW, base_vflags);
        }
    } else if (!is_keepalive) {
        /* Pure ACK / FIN sequence bounds */
        if (seq_gt(seq, win_right + 1U) ||
            (seq_lt(seq, snd->ack_una) && seq_lt(seq, snd->seq_nxt - HW_OVL_WIDE_WINDOW))) {
            return hw_make_drop(eng, HW_REASON_TCP_OUT_OF_WINDOW, base_vflags);
        }
    }

    /* 7. TCP Segment Overlap Hash-Conflict Trap (exact 4 KiB + 64 KiB segment ring) */
    bool is_benign_retrans = false;
    if (payload_len > 0U && !is_keepalive) {
        int ovl = hw_ovl_check_and_record(eng, flow, fidx, is_orig, seq, payload, payload_len, now_ns);
        if (ovl < 0) {
            eng->stats.tcp_overlap_conflicts++;
            flow->overlap_conflicts++;
            flow->flags |= HW_FLF_DESYNC;
            return hw_make_drop(eng, HW_REASON_TCP_OVERLAP_CONFLICT, base_vflags);
        }
        if (ovl == 1) {
            is_benign_retrans = true;
            eng->stats.tcp_benign_retrans++;
        }
    }

    /* 8. Commit Verified State Updates */
    if (opts.has_ts && (snd->flags & HW_DIRF_TS_OK)) {
        if (seq_geq(opts.ts_val, snd->ts_recent)) {
            snd->ts_recent = opts.ts_val;
        }
    }

    if (seq_gt(ack, rcv->ack_una)) {
        rcv->ack_una = ack;
    }

    uint32_t seg_end = seq + payload_len + ((f & HW_TH_FIN) ? 1U : 0U);
    if (!is_keepalive && seq_gt(seg_end, snd->seq_nxt)) {
        snd->seq_nxt = seg_end;
    }

    uint32_t adv_win = (uint32_t)win << snd->wscale;
    snd->win_eff = adv_win;
    if (adv_win > snd->max_win) {
        snd->max_win = adv_win;
    }

    /* 9. Full 11-State RFC 793 Teardown Transitions */
    bool fin = (f & HW_TH_FIN) != 0U;
    if (fin) {
        snd->flags |= HW_DIRF_FIN_SENT;
    }

    switch (flow->tcp_state) {
        case HW_TCP_ESTABLISHED:
            if (fin) {
                flow->tcp_state = is_orig ? HW_TCP_FIN_WAIT_1 : HW_TCP_CLOSE_WAIT;
            }
            break;

        case HW_TCP_FIN_WAIT_1:
            if (!is_orig) {
                bool orig_fin_acked = seq_geq(ack, flow->orig.seq_nxt);
                if (fin && orig_fin_acked) {
                    flow->tcp_state = HW_TCP_TIME_WAIT;
                } else if (fin) {
                    flow->tcp_state = HW_TCP_CLOSING;
                } else if (orig_fin_acked) {
                    flow->tcp_state = HW_TCP_FIN_WAIT_2;
                }
            }
            break;

        case HW_TCP_FIN_WAIT_2:
            if (!is_orig && fin) {
                flow->tcp_state = HW_TCP_TIME_WAIT;
            }
            break;

        case HW_TCP_CLOSING:
            if ((is_orig && seq_geq(ack, flow->repl.seq_nxt)) ||
                (!is_orig && seq_geq(ack, flow->orig.seq_nxt))) {
                flow->tcp_state = HW_TCP_TIME_WAIT;
            }
            break;

        case HW_TCP_CLOSE_WAIT:
            if (is_orig && fin) {
                flow->tcp_state = HW_TCP_LAST_ACK;
            }
            break;

        case HW_TCP_LAST_ACK:
            if (!is_orig && seq_geq(ack, flow->orig.seq_nxt)) {
                flow->tcp_state = HW_TCP_CLOSED;
            }
            break;

        case HW_TCP_TIME_WAIT:
            break;

        default:
            break;
    }

    flow->last_seen_ns = now_ns;
    if (is_orig) {
        flow->pkts_orig++;
        flow->bytes_orig += l4_len;
    } else {
        flow->pkts_repl++;
        flow->bytes_repl += l4_len;
    }

    if (is_benign_retrans) {
        return hw_make_pass(eng, HW_REASON_BENIGN_RETRANS,
                            (uint8_t)(base_vflags | HW_VFLAG_BENIGN_RETRANS),
                            fidx, tup.hash, flow->tcp_state, flow->prio);
    }
    return hw_make_pass(eng, HW_REASON_OK, base_vflags, fidx, tup.hash,
                        flow->tcp_state, flow->prio);
}

/* =========================================================================
 * Stateful UDP Engine (DNS, WireGuard, QUIC, NTP)
 * ========================================================================= */

static hw_verdict_t hw_process_udp(hw_engine_t *eng,
                                   uint8_t wire_family,
                                   const uint8_t wire_src[16],
                                   const uint8_t wire_dst[16],
                                   uint8_t ttl,
                                   const uint8_t *udp,
                                   uint32_t l4_len,
                                   uint64_t now_ns,
                                   uint8_t dir,
                                   uint8_t pin_priority,
                                   uint8_t base_vflags) {
    if (l4_len < 8U) {
        return hw_make_drop(eng, HW_REASON_UDP_BAD_LEN, base_vflags);
    }

    uint16_t sport = hw_rd16_be(udp);
    uint16_t dport = hw_rd16_be(udp + 2U);
    uint16_t ulen  = hw_rd16_be(udp + 4U);
    uint16_t ucsum = hw_rd16_be(udp + 6U);

    if (sport == 0U || dport == 0U) {
        return hw_make_drop(eng, HW_REASON_UDP_BAD_PORT, base_vflags);
    }
    /* Strict RFC 768 / 8200 length match: rejects truncation AND unchecksummed trailing covert bytes */
    if (ulen < 8U || ulen != l4_len) {
        return hw_make_drop(eng, HW_REASON_UDP_BAD_LEN, base_vflags);
    }

    if (eng->cfg_flags & HW_CFG_STRICT_L4_CSUM) {
        if (wire_family == HW_AF_INET6 && ucsum == 0U) {
            /* RFC 8200 §8.1: zero UDP checksum is illegal in IPv6 */
            return hw_make_drop(eng, HW_REASON_UDP_BAD_CHECKSUM, base_vflags);
        }
        if (ucsum != 0U) {
            if (!hw_verify_l4_csum(wire_family, wire_src, wire_dst, HW_IPPROTO_UDP, udp, ulen)) {
                return hw_make_drop(eng, HW_REASON_UDP_BAD_CHECKSUM, base_vflags);
            }
        }
    }

    hw_tuple_t tup;
    hw_make_tuple(eng, wire_family, wire_src, wire_dst, sport, dport, HW_IPPROTO_UDP, &tup);
    if (tup.mapped_v4) base_vflags |= HW_VFLAG_IPV4_MAPPED_V6;

    uint8_t clamped_pin = pin_priority > HW_PRIO_PINNED ? HW_PRIO_PINNED : pin_priority;
    uint32_t fidx = hw_flow_lookup(eng, &tup);

    if (fidx != UINT32_MAX && hw_flow_is_expired(&eng->flows[fidx], now_ns)) {
        hw_flow_release_slot(eng, fidx, false);
        fidx = UINT32_MAX;
    }

    if (fidx == UINT32_MAX) {
        uint8_t init_prio = clamped_pin > HW_PRIO_NEW_UDP ? clamped_pin : HW_PRIO_NEW_UDP;
        fidx = hw_flow_alloc(eng, &tup, init_prio, now_ns);
        if (fidx == UINT32_MAX) {
            eng->stats.table_pressure_drops++;
            return hw_make_drop(eng, HW_REASON_TABLE_PRESSURE, base_vflags);
        }
        hw_flow_entry_t *flow = &eng->flows[fidx];
        flow->orig_dir = dir & 1U;
        flow->orig.baseline_ttl = ttl;
        flow->orig.min_ttl = ttl;
        flow->orig.flags |= HW_DIRF_HAS_TTL;
        flow->pkts_orig = 1;
        flow->bytes_orig = ulen;
        return hw_make_pass(eng, HW_REASON_OK, base_vflags, fidx, tup.hash, 0, flow->prio);
    }

    hw_flow_entry_t *flow = &eng->flows[fidx];
    uint8_t is_orig = (tup.src_is_a == flow->orig_is_a) ? 1U : 0U;
    hw_tcp_dir_t *snd = is_orig ? &flow->orig : &flow->repl;

    if (hw_check_ttl_chaff(snd, ttl)) {
        eng->stats.tcp_ttl_chaff++;
        return hw_make_drop(eng, HW_REASON_TTL_CHAFF, base_vflags);
    }

    if (clamped_pin > flow->prio) {
        hw_flow_set_prio(eng, flow, clamped_pin);
    }

    if (!is_orig) {
        flow->flags |= HW_FLF_BIDIR;
        hw_flow_set_prio(eng, flow, HW_PRIO_ESTABLISHED);
        flow->pkts_repl++;
        flow->bytes_repl += ulen;
    } else {
        flow->pkts_orig++;
        flow->bytes_orig += ulen;
    }
    flow->last_seen_ns = now_ns;

    return hw_make_pass(eng, HW_REASON_OK, base_vflags, fidx, tup.hash, 0, flow->prio);
}

/* =========================================================================
 * Stateful ICMPv4 / ICMPv6 Coherence Engine (RFC 4890 / RFC 5927)
 * ========================================================================= */

static bool hw_icmp_validate_embedded_flow(const hw_engine_t *eng,
                                           uint8_t outer_family,
                                           const uint8_t *inner,
                                           uint32_t inner_len,
                                           uint64_t now_ns) {
    uint8_t in_src[16], in_dst[16];
    memset(in_src, 0, sizeof(in_src));
    memset(in_dst, 0, sizeof(in_dst));
    uint8_t in_proto = 0;
    uint32_t l3_len = 0;

    if (outer_family == HW_AF_INET) {
        if (inner_len < 28U) return false;
        if ((inner[0] >> 4) != 4U) return false;
        l3_len = ((uint32_t)(inner[0] & 0x0FU)) * 4U;
        if (l3_len < 20U || inner_len < l3_len + 8U) return false;
        in_proto = inner[9];
        memcpy(in_src, inner + 12U, 4U);
        memcpy(in_dst, inner + 16U, 4U);
    } else {
        if (inner_len < 48U) return false;
        if ((inner[0] >> 4) != 6U) return false;
        l3_len = 40U;
        in_proto = inner[6];
        memcpy(in_src, inner + 8U, 16U);
        memcpy(in_dst, inner + 24U, 16U);
    }

    if (in_proto != HW_IPPROTO_TCP && in_proto != HW_IPPROTO_UDP) {
        return false;
    }

    const uint8_t *in_l4 = inner + l3_len;
    uint16_t sport = hw_rd16_be(in_l4);
    uint16_t dport = hw_rd16_be(in_l4 + 2U);

    hw_tuple_t tup;
    hw_make_tuple(eng, outer_family, in_src, in_dst, sport, dport, in_proto, &tup);
    uint32_t fidx = hw_flow_lookup(eng, &tup);
    if (fidx == UINT32_MAX || hw_flow_is_expired(&eng->flows[fidx], now_ns)) {
        return false;
    }

    /* RFC 5927: for TCP embedded errors, validate embedded TCP sequence number! */
    if (in_proto == HW_IPPROTO_TCP) {
        const hw_flow_entry_t *f = &eng->flows[fidx];
        uint32_t embedded_seq = hw_rd32_be(in_l4 + 4U);
        uint8_t is_orig = (tup.src_is_a == f->orig_is_a) ? 1U : 0U;
        const hw_tcp_dir_t *snd = is_orig ? &f->orig : &f->repl;
        uint32_t lo = snd->ack_una;
        uint32_t hi = snd->seq_nxt;
        if (seq_lt(embedded_seq, lo - 65535U) || seq_gt(embedded_seq, hi + 1U)) {
            return false;
        }
    }
    return true;
}

static hw_verdict_t hw_process_icmp(hw_engine_t *eng,
                                    uint8_t wire_family,
                                    const uint8_t wire_src[16],
                                    const uint8_t wire_dst[16],
                                    uint8_t ttl,
                                    const uint8_t *icmp,
                                    uint32_t l4_len,
                                    uint64_t now_ns,
                                    uint8_t pin_priority,
                                    uint8_t base_vflags) {
    if (l4_len < 8U) {
        return hw_make_drop(eng, HW_REASON_ICMP_BAD_LEN, base_vflags);
    }

    if (eng->cfg_flags & HW_CFG_STRICT_L4_CSUM) {
        bool ok = (wire_family == HW_AF_INET)
                      ? hw_verify_icmpv4_csum(icmp, l4_len)
                      : hw_verify_l4_csum(HW_AF_INET6, wire_src, wire_dst, HW_IPPROTO_ICMPV6, icmp, l4_len);
        if (!ok) {
            return hw_make_drop(eng, HW_REASON_ICMP_BAD_CHECKSUM, base_vflags);
        }
    }

    uint8_t type = icmp[0];
    uint8_t proto = (wire_family == HW_AF_INET) ? HW_IPPROTO_ICMP : HW_IPPROTO_ICMPV6;

    /* Reject ICMP Redirects unconditionally */
    if ((wire_family == HW_AF_INET && type == 5U) ||
        (wire_family == HW_AF_INET6 && type == 137U)) {
        return hw_make_drop(eng, HW_REASON_ICMP_REDIRECT, base_vflags);
    }

    /* Reject covert oversized ICMP packets */
    if (l4_len > HW_ICMP_MAX_PAYLOAD) {
        return hw_make_drop(eng, HW_REASON_ICMP_OVERSIZED, base_vflags);
    }

    /* ICMPv4 / ICMPv6 Error messages: MUST match an active flow (RFC 4890 / 5927) */
    bool is_error = (wire_family == HW_AF_INET && (type == 3U || type == 11U || type == 12U)) ||
                    (wire_family == HW_AF_INET6 && (type >= 1U && type <= 4U));
    if (is_error) {
        if (!hw_icmp_validate_embedded_flow(eng, wire_family, icmp + 8U, l4_len - 8U, now_ns)) {
            return hw_make_drop(eng, HW_REASON_ICMP_UNSOLICITED_ERR, base_vflags);
        }
        return hw_make_pass(eng, HW_REASON_OK, base_vflags, UINT32_MAX, 0, 0, HW_PRIO_ESTABLISHED);
    }

    /* RFC 4890 Essential ICMPv6 NDP (RS=133, RA=134, NS=135, NA=136): MUST have hop_limit == 255 */
    if (wire_family == HW_AF_INET6 && (type >= 133U && type <= 136U)) {
        if (ttl != 255U) {
            return hw_make_drop(eng, HW_REASON_ICMP_INVALID, base_vflags);
        }
        return hw_make_pass(eng, HW_REASON_OK, base_vflags, UINT32_MAX, 0, 0, HW_PRIO_NEW_UDP);
    }

    /* Stateful Echo Request / Echo Reply tracking */
    bool is_echo_req = (wire_family == HW_AF_INET && type == 8U) ||
                       (wire_family == HW_AF_INET6 && type == 128U);
    bool is_echo_rep = (wire_family == HW_AF_INET && type == 0U) ||
                       (wire_family == HW_AF_INET6 && type == 129U);

    if (is_echo_req || is_echo_rep) {
        uint16_t echo_id  = hw_rd16_be(icmp + 4U);
        uint16_t echo_seq = hw_rd16_be(icmp + 6U);

        hw_tuple_t tup;
        hw_make_tuple(eng, wire_family, wire_src, wire_dst, echo_id, echo_id, proto, &tup);
        uint32_t fidx = hw_flow_lookup(eng, &tup);
        if (fidx != UINT32_MAX && hw_flow_is_expired(&eng->flows[fidx], now_ns)) {
            hw_flow_release_slot(eng, fidx, false);
            fidx = UINT32_MAX;
        }

        if (is_echo_rep) {
            if (fidx == UINT32_MAX) {
                return hw_make_drop(eng, HW_REASON_ICMP_UNSOLICITED_ERR, base_vflags);
            }
            hw_flow_entry_t *f = &eng->flows[fidx];
            f->flags |= HW_FLF_BIDIR;
            f->last_seen_ns = now_ns;
            f->pkts_repl++;
            return hw_make_pass(eng, HW_REASON_OK, base_vflags, fidx, tup.hash, 0, f->prio);
        }

        /* Echo Request */
        uint8_t clamped_pin = pin_priority > HW_PRIO_PINNED ? HW_PRIO_PINNED : pin_priority;
        if (fidx == UINT32_MAX) {
            uint8_t init_prio = clamped_pin > HW_PRIO_NEW_UDP ? clamped_pin : HW_PRIO_NEW_UDP;
            fidx = hw_flow_alloc(eng, &tup, init_prio, now_ns);
            if (fidx == UINT32_MAX) {
                eng->stats.table_pressure_drops++;
                return hw_make_drop(eng, HW_REASON_TABLE_PRESSURE, base_vflags);
            }
        }
        hw_flow_entry_t *f = &eng->flows[fidx];
        f->icmp_echo_seq = echo_seq;
        f->last_seen_ns = now_ns;
        f->pkts_orig++;
        return hw_make_pass(eng, HW_REASON_OK, base_vflags, fidx, tup.hash, 0, f->prio);
    }

    /* Deprecated/unknown ICMP types (Source Quench, Timestamp, Info, etc.) */
    return hw_make_drop(eng, HW_REASON_ICMP_INVALID, base_vflags);
}

/* =========================================================================
 * Bounded IPv4 / IPv6 Fragment Reassembly Table (RFC 1858 / 5722 / 6946)
 * ========================================================================= */

static void hw_frag_release_entry(hw_engine_t *eng, uint32_t slot_idx) {
    hw_frag_entry_t *fe = &eng->frags[slot_idx];
    if (fe->buf_idx < HW_FRAG_BUFS) {
        eng->frag_bufs[fe->buf_idx].in_use = 0;
        eng->frag_bufs[fe->buf_idx].owner_slot = UINT32_MAX;
    }
    memset(fe, 0, sizeof(*fe));
    fe->buf_idx = HW_FRAG_BUF_NONE;
}

static uint16_t hw_frag_alloc_buf(hw_engine_t *eng, uint32_t owner_slot, uint64_t now_ns) {
    for (uint32_t i = 0; i < HW_FRAG_BUFS; ++i) {
        uint32_t idx = (eng->frag_buf_cursor + i) % HW_FRAG_BUFS;
        if (!eng->frag_bufs[idx].in_use) {
            eng->frag_buf_cursor = (idx + 1U) % HW_FRAG_BUFS;
            eng->frag_bufs[idx].in_use = 1;
            eng->frag_bufs[idx].owner_slot = owner_slot;
            return (uint16_t)idx;
        }
    }

    /* Evict oldest buffer owner */
    uint32_t victim_buf = 0;
    uint64_t oldest = UINT64_MAX;
    for (uint32_t i = 0; i < HW_FRAG_BUFS; ++i) {
        uint32_t os = eng->frag_bufs[i].owner_slot;
        if (os >= HW_FRAG_SLOTS || eng->frags[os].state == HW_FRAG_EMPTY) {
            victim_buf = i;
            break;
        }
        if (eng->frags[os].first_seen_ns < oldest ||
            (now_ns > eng->frags[os].first_seen_ns &&
             (now_ns - eng->frags[os].first_seen_ns) > HW_FRAG_TTL_NS)) {
            oldest = eng->frags[os].first_seen_ns;
            victim_buf = i;
        }
    }
    uint32_t os = eng->frag_bufs[victim_buf].owner_slot;
    if (os < HW_FRAG_SLOTS) {
        hw_frag_release_entry(eng, os);
    }
    eng->frag_bufs[victim_buf].in_use = 1;
    eng->frag_bufs[victim_buf].owner_slot = owner_slot;
    return (uint16_t)victim_buf;
}

static uint64_t hw_frag_hash(const hw_engine_t *eng,
                             uint8_t family,
                             const uint8_t src[16],
                             const uint8_t dst[16],
                             uint32_t frag_id,
                             uint8_t proto_key) {
    uint8_t buf[38];
    memcpy(buf, src, 16);
    memcpy(buf + 16, dst, 16);
    buf[32] = (uint8_t)(frag_id >> 24);
    buf[33] = (uint8_t)(frag_id >> 16);
    buf[34] = (uint8_t)(frag_id >> 8);
    buf[35] = (uint8_t)(frag_id & 0xFFU);
    buf[36] = family;
    buf[37] = proto_key;
    return hw_siphash24(eng->key_k0 ^ 0xF00DF00DF00DF00DULL, eng->key_k1, buf, sizeof(buf));
}

static bool hw_frag_id_active(const hw_engine_t *eng,
                              uint8_t family,
                              const uint8_t src[16],
                              const uint8_t dst[16],
                              uint32_t frag_id,
                              uint64_t now_ns) {
    uint64_t h = hw_frag_hash(eng, family, src, dst, frag_id, 0);
    uint32_t base = (uint32_t)(h & (HW_FRAG_BUCKETS - 1U)) * HW_FRAG_WAYS;
    for (uint32_t w = 0; w < HW_FRAG_WAYS; ++w) {
        const hw_frag_entry_t *fe = &eng->frags[base + w];
        if (fe->state != HW_FRAG_EMPTY &&
            fe->key_hash == h &&
            fe->family == family &&
            fe->frag_id == frag_id &&
            memcmp(fe->src_ip, src, 16) == 0 &&
            memcmp(fe->dst_ip, dst, 16) == 0 &&
            (now_ns <= fe->first_seen_ns || (now_ns - fe->first_seen_ns) <= HW_FRAG_TTL_NS)) {
            return true;
        }
    }
    return false;
}

static hw_verdict_t hw_process_l4(hw_engine_t *eng,
                                  uint8_t wire_family,
                                  const uint8_t wire_src[16],
                                  const uint8_t wire_dst[16],
                                  uint8_t proto,
                                  uint8_t ttl,
                                  const uint8_t *l4,
                                  uint32_t l4_len,
                                  uint64_t now_ns,
                                  uint8_t dir,
                                  uint8_t pin_priority,
                                  uint8_t base_vflags) {
    switch (proto) {
        case HW_IPPROTO_TCP:
            return hw_process_tcp(eng, wire_family, wire_src, wire_dst, ttl,
                                  l4, l4_len, now_ns, dir, pin_priority, base_vflags);
        case HW_IPPROTO_UDP:
            return hw_process_udp(eng, wire_family, wire_src, wire_dst, ttl,
                                  l4, l4_len, now_ns, dir, pin_priority, base_vflags);
        case HW_IPPROTO_ICMP:
            if (wire_family != HW_AF_INET) {
                return hw_make_drop(eng, HW_REASON_ICMP_INVALID, base_vflags);
            }
            return hw_process_icmp(eng, wire_family, wire_src, wire_dst, ttl,
                                   l4, l4_len, now_ns, pin_priority, base_vflags);
        case HW_IPPROTO_ICMPV6:
            if (wire_family != HW_AF_INET6) {
                return hw_make_drop(eng, HW_REASON_ICMP_INVALID, base_vflags);
            }
            return hw_process_icmp(eng, wire_family, wire_src, wire_dst, ttl,
                                   l4, l4_len, now_ns, pin_priority, base_vflags);
        case HW_IPPROTO_ESP:
        case HW_IPPROTO_AH:
            return hw_make_pass(eng, HW_REASON_OK, base_vflags, UINT32_MAX, 0, 0, HW_PRIO_NEW_UDP);
        default:
            return hw_make_drop(eng, HW_REASON_IP_BAD_VERSION, base_vflags);
    }
}

/*
 * Insert one validated fragment into the bounded fragment slab.
 * On completion, reassembles into eng->reasm_scratch and runs hw_process_l4().
 */
static hw_verdict_t hw_process_fragment(hw_engine_t *eng,
                                        uint8_t wire_family,
                                        const uint8_t wire_src[16],
                                        const uint8_t wire_dst[16],
                                        uint8_t l4_proto,
                                        uint8_t ttl,
                                        uint32_t frag_id,
                                        uint32_t frag_off,
                                        bool mf,
                                        const uint8_t *ip_hdr,
                                        uint32_t ip_hdr_len,
                                        const uint8_t *frag_pay,
                                        uint32_t frag_len,
                                        uint64_t now_ns,
                                        uint8_t dir,
                                        uint8_t pin_priority) {
    eng->stats.frags_received++;

    /* Non-final fragments must be non-empty, multiple of 8, and >= HW_FRAG_MIN_NONFINAL */
    if (mf) {
        if (frag_len == 0U || (frag_len & 7U) != 0U) {
            eng->stats.frags_dropped_other++;
            return hw_make_drop(eng, HW_REASON_FRAG_MALFORMED, 0);
        }
        if (frag_len < HW_FRAG_MIN_NONFINAL) {
            eng->stats.frags_dropped_tiny++;
            return hw_make_drop(eng, HW_REASON_FRAG_TINY, 0);
        }
    } else if (frag_len == 0U) {
        eng->stats.frags_dropped_other++;
        return hw_make_drop(eng, HW_REASON_FRAG_MALFORMED, 0);
    }

    /* RFC 1858 / RFC 7112 IPv4 & IPv6 offset < 20 TCP header split rejection */
    if (l4_proto == HW_IPPROTO_TCP && frag_off > 0U && frag_off < 20U) {
        eng->stats.frags_dropped_tiny++;
        return hw_make_drop(eng, HW_REASON_FRAG_TINY, 0);
    }

    /* First fragment must contain complete L4 header (RFC 1858 / RFC 7112 / RFC 8200) */
    if (frag_off == 0U) {
        uint32_t min_l4 = (l4_proto == HW_IPPROTO_TCP) ? 20U : 8U;
        if (frag_len < min_l4) {
            eng->stats.frags_dropped_tiny++;
            return hw_make_drop(eng, HW_REASON_FRAG_TINY, 0);
        }
        if (l4_proto == HW_IPPROTO_TCP) {
            uint32_t tcp_doff = ((uint32_t)(frag_pay[12] >> 4)) * 4U;
            if (tcp_doff < 20U || tcp_doff > frag_len) {
                eng->stats.frags_dropped_tiny++;
                return hw_make_drop(eng, HW_REASON_FRAG_TINY, 0);
            }
        }
    }

    /* Bounds check total reassembled size */
    if (frag_off > HW_FRAG_MAX_REASM || frag_len > HW_FRAG_MAX_REASM - frag_off) {
        eng->stats.frags_dropped_other++;
        return hw_make_drop(eng, HW_REASON_FRAG_OVERSIZE, 0);
    }
    uint32_t frag_end = frag_off + frag_len;

    /* Lookup or allocate fragment slot (IPv6 key ignores proto per RFC 8200 §4.5) */
    uint8_t proto_key = (wire_family == HW_AF_INET) ? l4_proto : 0U;
    uint64_t fhash = hw_frag_hash(eng, wire_family, wire_src, wire_dst, frag_id, proto_key);
    uint32_t base = (uint32_t)(fhash & (HW_FRAG_BUCKETS - 1U)) * HW_FRAG_WAYS;

    uint32_t slot = UINT32_MAX;
    uint32_t free_slot = UINT32_MAX;
    uint32_t oldest_slot = base;
    uint64_t oldest_ts = UINT64_MAX;

    for (uint32_t w = 0; w < HW_FRAG_WAYS; ++w) {
        uint32_t idx = base + w;
        hw_frag_entry_t *fe = &eng->frags[idx];
        if (fe->state != HW_FRAG_EMPTY &&
            now_ns > fe->first_seen_ns &&
            (now_ns - fe->first_seen_ns) > HW_FRAG_TTL_NS) {
            hw_frag_release_entry(eng, idx);
        }

        if (fe->state == HW_FRAG_EMPTY) {
            if (free_slot == UINT32_MAX) free_slot = idx;
            continue;
        }
        if (fe->key_hash == fhash &&
            fe->family == wire_family &&
            fe->frag_id == frag_id &&
            (wire_family == HW_AF_INET6 || fe->proto == l4_proto) &&
            memcmp(fe->src_ip, wire_src, 16) == 0 &&
            memcmp(fe->dst_ip, wire_dst, 16) == 0) {
            slot = idx;
            break;
        }
        if (fe->first_seen_ns < oldest_ts) {
            oldest_ts = fe->first_seen_ns;
            oldest_slot = idx;
        }
    }

    if (slot == UINT32_MAX) {
        slot = (free_slot != UINT32_MAX) ? free_slot : oldest_slot;
        if (eng->frags[slot].state != HW_FRAG_EMPTY) {
            hw_frag_release_entry(eng, slot);
        }
        hw_frag_entry_t *fe = &eng->frags[slot];
        fe->key_hash = fhash;
        fe->first_seen_ns = now_ns;
        fe->last_seen_ns = now_ns;
        memcpy(fe->src_ip, wire_src, 16);
        memcpy(fe->dst_ip, wire_dst, 16);
        fe->frag_id = frag_id;
        fe->family = wire_family;
        fe->proto = l4_proto;
        fe->state = HW_FRAG_ACTIVE;
        fe->ttl = ttl;
        fe->buf_idx = hw_frag_alloc_buf(eng, slot, now_ns);
    }

    hw_frag_entry_t *fe = &eng->frags[slot];
    fe->last_seen_ns = now_ns;

    /* Already poisoned by an earlier overlap? Drop entire train! */
    if (fe->state == HW_FRAG_POISONED) {
        eng->stats.frags_dropped_overlap++;
        return hw_make_drop(eng, HW_REASON_FRAG_POISONED, 0);
    }

    /* Check fragment count cap */
    if (fe->frag_count >= HW_FRAG_MAX_FRAGS) {
        fe->state = HW_FRAG_POISONED;
        eng->stats.frags_dropped_other++;
        return hw_make_drop(eng, HW_REASON_FRAG_TOO_MANY, 0);
    }

    /* Check overlap against all previously received intervals (RFC 1858 / RFC 5722) */
    for (uint8_t i = 0; i < fe->frag_count; ++i) {
        uint32_t s = fe->intervals[i].start;
        uint32_t e = fe->intervals[i].end;
        if (frag_off < e && frag_end > s) {
            fe->state = HW_FRAG_POISONED;
            if (fe->buf_idx < HW_FRAG_BUFS) {
                eng->frag_bufs[fe->buf_idx].in_use = 0;
                eng->frag_bufs[fe->buf_idx].owner_slot = UINT32_MAX;
                fe->buf_idx = HW_FRAG_BUF_NONE;
            }
            eng->stats.frags_dropped_overlap++;
            return hw_make_drop(eng, HW_REASON_FRAG_OVERLAP, 0);
        }
    }

    /* Consistency check against total_len */
    if (!mf) {
        if ((fe->flags & HW_FRAGF_HAS_LAST) && fe->total_len != frag_end) {
            fe->state = HW_FRAG_POISONED;
            eng->stats.frags_dropped_overlap++;
            return hw_make_drop(eng, HW_REASON_FRAG_OVERLAP, 0);
        }
        /* Ensure no earlier fragment extended past this final end */
        for (uint8_t i = 0; i < fe->frag_count; ++i) {
            if (fe->intervals[i].end > frag_end) {
                fe->state = HW_FRAG_POISONED;
                eng->stats.frags_dropped_overlap++;
                return hw_make_drop(eng, HW_REASON_FRAG_OVERLAP, 0);
            }
        }
        fe->flags |= HW_FRAGF_HAS_LAST;
        fe->total_len = frag_end;
    } else if ((fe->flags & HW_FRAGF_HAS_LAST) && frag_end > fe->total_len) {
        fe->state = HW_FRAG_POISONED;
        eng->stats.frags_dropped_overlap++;
        return hw_make_drop(eng, HW_REASON_FRAG_OVERLAP, 0);
    }

    /* Store fragment interval and copy payload bytes into reassembly buffer */
    fe->intervals[fe->frag_count].start = (uint16_t)frag_off;
    fe->intervals[fe->frag_count].end   = (uint16_t)frag_end;
    fe->frag_count++;
    fe->bytes_rcvd += frag_len;

    if (frag_off == 0U) {
        fe->flags |= HW_FRAGF_HAS_FIRST;
        fe->proto = l4_proto;
        fe->ttl = ttl;
        fe->ip_hdr_len = (uint8_t)(ip_hdr_len <= 60U ? ip_hdr_len : 40U);
        if (fe->buf_idx < HW_FRAG_BUFS) {
            memcpy(eng->frag_bufs[fe->buf_idx].saved_hdr, ip_hdr, fe->ip_hdr_len);
        }
    }
    if (fe->buf_idx < HW_FRAG_BUFS) {
        memcpy(eng->frag_bufs[fe->buf_idx].payload + frag_off, frag_pay, frag_len);
    }

    /* Complete reassembly? */
    if ((fe->flags & HW_FRAGF_HAS_FIRST) &&
        (fe->flags & HW_FRAGF_HAS_LAST) &&
        fe->bytes_rcvd == fe->total_len) {
        uint32_t total_pay = fe->total_len;
        uint8_t  final_proto = fe->proto;
        uint8_t  final_ttl = fe->ttl;
        uint16_t bidx = fe->buf_idx;

        if (bidx >= HW_FRAG_BUFS) {
            hw_frag_release_entry(eng, slot);
            eng->stats.frags_dropped_other++;
            return hw_make_drop(eng, HW_REASON_FRAG_TABLE_FULL, 0);
        }

        /* Copy completed payload into static scratch and immediately free frag entry + buf */
        memcpy(eng->reasm_scratch, eng->frag_bufs[bidx].payload, total_pay);
        hw_frag_release_entry(eng, slot);
        eng->stats.frags_reassembled++;

        return hw_process_l4(eng, wire_family, wire_src, wire_dst,
                             final_proto, final_ttl,
                             eng->reasm_scratch, total_pay,
                             now_ns, dir, pin_priority, HW_VFLAG_REASSEMBLED);
    }

    /* Clean non-overlapping fragment buffered, awaiting remaining fragments */
    return hw_make_pass(eng, HW_REASON_FRAG_BUFFERED, HW_VFLAG_FRAG_INCOMPLETE,
                        UINT32_MAX, fhash, 0, HW_PRIO_NEW_UDP);
}

/* =========================================================================
 * IPv4 & IPv6 L3 Parsers + Extension Header Gate (H1)
 * ========================================================================= */

static bool hw_ipv6_check_tlv_padding(const uint8_t *ext, uint32_t hdr_len) {
    /* Walk TLV options inside Hop-by-Hop or Destination Options (bytes 2..hdr_len) */
    uint32_t off = 2U;
    uint32_t pad_run = 0U;
    uint32_t total_pad = 0U;
    while (off < hdr_len) {
        uint8_t opt_type = ext[off];
        if (opt_type == 0U) { /* Pad1 */
            pad_run += 1U;
            total_pad += 1U;
            if (pad_run > HW_IPV6_MAX_PAD_RUN || total_pad > 14U) return false;
            off += 1U;
            continue;
        }
        if (off + 1U >= hdr_len) return false;
        uint8_t opt_len = ext[off + 1U];
        if (off + 2U + opt_len > hdr_len) return false;
        if (opt_type == 1U) { /* PadN (RFC 8200 §4.2: option data MUST be zero-filled!) */
            for (uint32_t k = 0; k < opt_len; ++k) {
                if (ext[off + 2U + k] != 0U) {
                    return false;
                }
            }
            pad_run += 2U + opt_len;
            total_pad += 2U + opt_len;
            if (pad_run > HW_IPV6_MAX_PAD_RUN || total_pad > 14U) return false;
        } else {
            pad_run = 0U;
        }
        off += 2U + opt_len;
    }
    return true;
}

static hw_verdict_t hw_process_ipv4(hw_engine_t *eng,
                                    const uint8_t *pkt,
                                    uint32_t len,
                                    uint64_t now_ns,
                                    uint8_t dir,
                                    uint8_t pin_priority) {
    if (len < 20U) {
        return hw_make_drop(eng, HW_REASON_IP_TRUNCATED, 0);
    }

    uint32_t ihl = (uint32_t)(pkt[0] & 0x0FU);
    if (ihl < 5U) {
        return hw_make_drop(eng, HW_REASON_IP_BAD_IHL, 0);
    }
    uint32_t hdr_len = ihl * 4U;
    if (hdr_len > len) {
        return hw_make_drop(eng, HW_REASON_IP_BAD_IHL, 0);
    }

    uint32_t total_len = hw_rd16_be(pkt + 2U);
    if (total_len < hdr_len || total_len > len) {
        return hw_make_drop(eng, HW_REASON_IP_BAD_LEN, 0);
    }

    if (eng->cfg_flags & HW_CFG_STRICT_IP_CSUM) {
        if (!hw_verify_ipv4_hdr_csum(pkt, hdr_len)) {
            return hw_make_drop(eng, HW_REASON_IP_BAD_CHECKSUM, 0);
        }
    }

    uint8_t ttl = pkt[8];
    if (ttl == 0U) {
        return hw_make_drop(eng, HW_REASON_IP_BAD_TTL, 0);
    }

    uint8_t proto = pkt[9];
    uint16_t frag_id = hw_rd16_be(pkt + 4U);
    uint16_t frag_field = hw_rd16_be(pkt + 6U);
    bool mf = (frag_field & 0x2000U) != 0U;
    uint32_t frag_off = (uint32_t)(frag_field & 0x1FFFU) * 8U;

    uint8_t src[16], dst[16];
    memset(src, 0, sizeof(src));
    memset(dst, 0, sizeof(dst));
    memcpy(src, pkt + 12U, 4U);
    memcpy(dst, pkt + 16U, 4U);

    uint32_t pay_len = total_len - hdr_len;
    const uint8_t *pay = pkt + hdr_len;

    if (mf || frag_off > 0U) {
        return hw_process_fragment(eng, HW_AF_INET, src, dst, proto, ttl,
                                   (uint32_t)frag_id, frag_off, mf,
                                   pkt, hdr_len, pay, pay_len,
                                   now_ns, dir, pin_priority);
    }

    return hw_process_l4(eng, HW_AF_INET, src, dst, proto, ttl,
                         pay, pay_len, now_ns, dir, pin_priority, 0);
}

static hw_verdict_t hw_process_ipv6(hw_engine_t *eng,
                                    const uint8_t *pkt,
                                    uint32_t len,
                                    uint64_t now_ns,
                                    uint8_t dir,
                                    uint8_t pin_priority) {
    if (len < 40U) {
        return hw_make_drop(eng, HW_REASON_IP_TRUNCATED, 0);
    }

    uint32_t payload_len = hw_rd16_be(pkt + 4U);
    if (40U + payload_len > len) {
        return hw_make_drop(eng, HW_REASON_IP_BAD_LEN, 0);
    }

    uint8_t hop_limit = pkt[7];
    if (hop_limit == 0U) {
        return hw_make_drop(eng, HW_REASON_IP_BAD_TTL, 0);
    }

    const uint8_t *src = pkt + 8U;
    const uint8_t *dst = pkt + 24U;

    /* RFC 4038 §4.2: IPv4-mapped IPv6 (::ffff:0:0/96) MUST NOT appear on the wire */
    bool src_mapped = hw_is_ipv4_mapped_v6(src);
    bool dst_mapped = hw_is_ipv4_mapped_v6(dst);
    if (src_mapped || dst_mapped) {
        if ((eng->cfg_flags & HW_CFG_DROP_V4MAPPED_V6) != 0U || !(src_mapped && dst_mapped)) {
            eng->stats.ipv6_ext_dropped++;
            return hw_make_drop(eng, HW_REASON_IPV6_V4MAPPED, HW_VFLAG_IPV4_MAPPED_V6);
        }
    }

    uint8_t next_hdr = pkt[6];
    uint32_t off = 40U;
    uint32_t end = 40U + payload_len;

    /* Strictly bounded IPv6 extension header walk (max 4 ext headers) */
    uint32_t ext_count = 0U;
    uint8_t  seen_hop   = 0U;
    uint8_t  seen_route = 0U;
    uint8_t  seen_frag  = 0U;
    uint8_t  seen_ah    = 0U;
    uint8_t  seen_dest  = 0U;

    while (next_hdr == HW_IPPROTO_IPV6_HOP   ||
           next_hdr == HW_IPPROTO_IPV6_ROUTE ||
           next_hdr == HW_IPPROTO_IPV6_FRAG  ||
           next_hdr == HW_IPPROTO_IPV6_DEST  ||
           next_hdr == HW_IPPROTO_AH         ||
           next_hdr == HW_IPPROTO_IPV6_NONE) {

        if (next_hdr == HW_IPPROTO_IPV6_NONE) {
            eng->stats.ipv6_ext_dropped++;
            return hw_make_drop(eng, HW_REASON_IPV6_EXT_MALFORMED, 0);
        }

        ext_count++;
        if (ext_count > HW_IPV6_MAX_EXT_HDRS) {
            eng->stats.ipv6_ext_dropped++;
            return hw_make_drop(eng, HW_REASON_IPV6_EXT_TOO_DEEP, 0);
        }

        if (next_hdr == HW_IPPROTO_IPV6_HOP) {
            /* Hop-by-Hop MUST appear only once and strictly first (RFC 8200 §4.1) */
            if (seen_hop || ext_count != 1U) {
                eng->stats.ipv6_ext_dropped++;
                return hw_make_drop(eng, seen_hop ? HW_REASON_IPV6_EXT_LOOP : HW_REASON_IPV6_EXT_ORDER, 0);
            }
            if (off + 8U > end) {
                eng->stats.ipv6_ext_dropped++;
                return hw_make_drop(eng, HW_REASON_IPV6_EXT_MALFORMED, 0);
            }
            uint32_t hlen = ((uint32_t)pkt[off + 1U] + 1U) * 8U;
            if (off + hlen > end) {
                eng->stats.ipv6_ext_dropped++;
                return hw_make_drop(eng, HW_REASON_IPV6_EXT_MALFORMED, 0);
            }
            if (!hw_ipv6_check_tlv_padding(pkt + off, hlen)) {
                eng->stats.ipv6_ext_dropped++;
                return hw_make_drop(eng, HW_REASON_IPV6_PAD_ABUSE, 0);
            }
            seen_hop = 1;
            next_hdr = pkt[off];
            off += hlen;
        } else if (next_hdr == HW_IPPROTO_IPV6_ROUTE) {
            if (seen_route) {
                eng->stats.ipv6_ext_dropped++;
                return hw_make_drop(eng, HW_REASON_IPV6_EXT_LOOP, 0);
            }
            /* RFC 8200 §4.1: Routing MUST precede Fragment and AH */
            if (seen_frag || seen_ah) {
                eng->stats.ipv6_ext_dropped++;
                return hw_make_drop(eng, HW_REASON_IPV6_EXT_ORDER, 0);
            }
            if (off + 8U > end) {
                eng->stats.ipv6_ext_dropped++;
                return hw_make_drop(eng, HW_REASON_IPV6_EXT_MALFORMED, 0);
            }
            uint32_t hlen = ((uint32_t)pkt[off + 1U] + 1U) * 8U;
            if (off + hlen > end) {
                eng->stats.ipv6_ext_dropped++;
                return hw_make_drop(eng, HW_REASON_IPV6_EXT_MALFORMED, 0);
            }
            uint8_t routing_type = pkt[off + 2U];
            uint8_t segs_left = pkt[off + 3U];
            /* Unconditional DROP of Routing Header Type 0 (RH0, RFC 5095) */
            if (routing_type == 0U || (routing_type != 2U && routing_type != 4U && segs_left > 0U)) {
                eng->stats.ipv6_ext_dropped++;
                return hw_make_drop(eng, HW_REASON_IPV6_RH0, 0);
            }
            seen_route = 1;
            next_hdr = pkt[off];
            off += hlen;
        } else if (next_hdr == HW_IPPROTO_IPV6_FRAG) {
            if (seen_frag) {
                eng->stats.ipv6_ext_dropped++;
                return hw_make_drop(eng, HW_REASON_IPV6_EXT_LOOP, 0);
            }
            /* RFC 8200 §4.1: Fragment header MUST precede AH/ESP */
            if (seen_ah) {
                eng->stats.ipv6_ext_dropped++;
                return hw_make_drop(eng, HW_REASON_IPV6_EXT_ORDER, 0);
            }
            if (off + 8U > end) {
                eng->stats.ipv6_ext_dropped++;
                return hw_make_drop(eng, HW_REASON_IPV6_EXT_MALFORMED, 0);
            }
            seen_frag = 1;
            uint8_t  frag_next = pkt[off];
            uint8_t  frag_res1 = pkt[off + 1U];
            uint16_t off_res_m = hw_rd16_be(pkt + off + 2U);
            uint32_t frag_id   = hw_rd32_be(pkt + off + 4U);
            uint32_t frag_off  = (uint32_t)(off_res_m & 0xFFF8U);
            uint16_t frag_res2 = (uint16_t)(off_res_m & 0x0006U);
            bool mf            = (off_res_m & 0x0001U) != 0U;
            off += 8U;

            /* RFC 6946 / RFC 8200 IPv6 Atomic Fragment (frag_off == 0 && !mf) */
            if (frag_off == 0U && !mf) {
                bool suspicious = (eng->cfg_flags & HW_CFG_DROP_ATOMIC_FRAG) != 0U ||
                                  frag_res1 != 0U || frag_res2 != 0U ||
                                  frag_id == 0U || ext_count > 1U ||
                                  frag_next == HW_IPPROTO_TCP ||
                                  hw_frag_id_active(eng, HW_AF_INET6, src, dst, frag_id, now_ns);
                if (suspicious) {
                    eng->stats.ipv6_ext_dropped++;
                    return hw_make_drop(eng, HW_REASON_IPV6_ATOMIC_FRAG, 0);
                }
                /* If strict drop disabled and completely clean, isolate from frag slab */
                next_hdr = frag_next;
                continue;
            }

            /* Real IPv6 fragment -> bounded reassembly slab with RFC 5722 overlap rejection */
            return hw_process_fragment(eng, HW_AF_INET6, src, dst, frag_next, hop_limit,
                                       frag_id, frag_off, mf,
                                       pkt, 40U, pkt + off, end - off,
                                       now_ns, dir, pin_priority);
        } else if (next_hdr == HW_IPPROTO_IPV6_DEST) {
            /* DestOpt allowed once before Routing, once after Routing (max 2 total) */
            if ((!seen_route && seen_dest >= 1U) || seen_dest >= 2U) {
                eng->stats.ipv6_ext_dropped++;
                return hw_make_drop(eng, HW_REASON_IPV6_EXT_LOOP, 0);
            }
            if (off + 8U > end) {
                eng->stats.ipv6_ext_dropped++;
                return hw_make_drop(eng, HW_REASON_IPV6_EXT_MALFORMED, 0);
            }
            uint32_t hlen = ((uint32_t)pkt[off + 1U] + 1U) * 8U;
            if (off + hlen > end) {
                eng->stats.ipv6_ext_dropped++;
                return hw_make_drop(eng, HW_REASON_IPV6_EXT_MALFORMED, 0);
            }
            if (!hw_ipv6_check_tlv_padding(pkt + off, hlen)) {
                eng->stats.ipv6_ext_dropped++;
                return hw_make_drop(eng, HW_REASON_IPV6_PAD_ABUSE, 0);
            }
            seen_dest++;
            next_hdr = pkt[off];
            off += hlen;
        } else if (next_hdr == HW_IPPROTO_AH) {
            if (seen_ah) {
                eng->stats.ipv6_ext_dropped++;
                return hw_make_drop(eng, HW_REASON_IPV6_EXT_LOOP, 0);
            }
            if (off + 12U > end) {
                eng->stats.ipv6_ext_dropped++;
                return hw_make_drop(eng, HW_REASON_IPV6_EXT_MALFORMED, 0);
            }
            uint32_t hlen = ((uint32_t)pkt[off + 1U] + 2U) * 4U;
            if (hlen < 12U || off + hlen > end) {
                eng->stats.ipv6_ext_dropped++;
                return hw_make_drop(eng, HW_REASON_IPV6_EXT_MALFORMED, 0);
            }
            seen_ah = 1;
            next_hdr = pkt[off];
            off += hlen;
        }
    }

    return hw_process_l4(eng, HW_AF_INET6, src, dst, next_hdr, hop_limit,
                         pkt + off, end - off, now_ns, dir, pin_priority, 0);
}

/* =========================================================================
 * Public API Implementation
 * ========================================================================= */

hw_engine_t *hw_engine_create(uint64_t seed_lo, uint64_t seed_hi) {
    hw_engine_t *eng = (hw_engine_t *)calloc(1U, sizeof(hw_engine_t));
    if (!eng) return NULL;

    eng->key_k0 = seed_lo;
    eng->key_k1 = seed_hi;
    eng->cfg_flags = HW_CFG_DEFAULT;
    eng->stats.slab_bytes = sizeof(hw_engine_t);

    for (uint32_t i = 0; i < HW_FLOW_MAX; ++i) {
        eng->flows[i].orig.ovl_slot = HW_OVL_NONE;
        eng->flows[i].repl.ovl_slot = HW_OVL_NONE;
    }
    for (uint32_t i = 0; i < HW_FRAG_SLOTS; ++i) {
        eng->frags[i].buf_idx = HW_FRAG_BUF_NONE;
    }
    for (uint32_t i = 0; i < HW_FRAG_BUFS; ++i) {
        eng->frag_bufs[i].owner_slot = UINT32_MAX;
    }

    /* Silence unused helper warning if optimized away */
    (void)hw_compute_ipv4_hdr_csum;

    return eng;
}

void hw_engine_destroy(hw_engine_t *eng) {
    free(eng);
}

void hw_engine_set_config(hw_engine_t *eng, uint32_t cfg_flags) {
    if (!eng) return;
    eng->cfg_flags = cfg_flags;
}

hw_verdict_t hw_process_packet(hw_engine_t *eng,
                               const uint8_t *pkt,
                               uint32_t len,
                               uint64_t now_ns,
                               uint8_t dir,
                               uint8_t pin_priority) {
    if (!eng || !pkt || len == 0U) {
        hw_verdict_t v;
        memset(&v, 0, sizeof(v));
        v.action = HW_ACT_DROP;
        v.reason = HW_REASON_IP_TRUNCATED;
        v.flow_idx = UINT32_MAX;
        if (eng) {
            eng->stats.pkts_total++;
            eng->stats.pkts_dropped++;
        }
        return v;
    }

    eng->stats.pkts_total++;

    /* Optional L2 Ethernet (+ single 802.1Q VLAN) stripping */
    uint8_t ver = (uint8_t)(pkt[0] >> 4);
    bool strip_eth = ((dir & HW_DIR_FLAG_ETHERNET) != 0U);
    if (!strip_eth && ver != 4U && ver != 6U && len >= 14U) {
        uint16_t etype = hw_rd16_be(pkt + 12U);
        if (etype == 0x0800U || etype == 0x86DDU || etype == 0x8100U) {
            strip_eth = true;
        }
    }
    if (strip_eth) {
        if (len < 14U) {
            return hw_make_drop(eng, HW_REASON_IP_TRUNCATED, 0);
        }
        uint16_t etype = hw_rd16_be(pkt + 12U);
        uint32_t l2_off = 14U;
        if (etype == 0x8100U) {
            if (len < 18U) return hw_make_drop(eng, HW_REASON_IP_TRUNCATED, 0);
            etype = hw_rd16_be(pkt + 16U);
            l2_off = 18U;
        }
        if (etype != 0x0800U && etype != 0x86DDU) {
            return hw_make_drop(eng, HW_REASON_IP_BAD_VERSION, 0);
        }
        pkt += l2_off;
        len -= l2_off;
        if (len == 0U) {
            return hw_make_drop(eng, HW_REASON_IP_TRUNCATED, 0);
        }
        ver = (uint8_t)(pkt[0] >> 4);
    }

    if (ver == 4U) {
        return hw_process_ipv4(eng, pkt, len, now_ns, (uint8_t)(dir & 1U), pin_priority);
    }
    if (ver == 6U) {
        return hw_process_ipv6(eng, pkt, len, now_ns, (uint8_t)(dir & 1U), pin_priority);
    }
    return hw_make_drop(eng, HW_REASON_IP_BAD_VERSION, 0);
}

void hw_engine_stats(const hw_engine_t *eng, hw_stats_t *out) {
    if (!eng || !out) return;
    *out = eng->stats;
}

size_t hw_engine_slab_bytes(void) {
    return sizeof(struct hw_engine);
}

size_t hw_flow_entry_bytes(void) {
    return sizeof(hw_flow_entry_t);
}

/* =========================================================================
 * Native Wire-Speed Batch Benchmark (Zero-Malloc, Pure C11)
 * ========================================================================= */

static inline uint64_t hw_monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void hw_heapsort_u64(uint64_t *a, uint32_t n) {
    if (n < 2U) return;
    for (uint32_t start = n / 2U; start > 0U; --start) {
        uint32_t root = start - 1U;
        for (;;) {
            uint32_t child = root * 2U + 1U;
            if (child >= n) break;
            if (child + 1U < n && a[child] < a[child + 1U]) child++;
            if (a[root] < a[child]) {
                uint64_t tmp = a[root];
                a[root] = a[child];
                a[child] = tmp;
                root = child;
            } else {
                break;
            }
        }
    }
    for (uint32_t end = n - 1U; end > 0U; --end) {
        uint64_t tmp = a[end];
        a[end] = a[0];
        a[0] = tmp;
        uint32_t root = 0U;
        for (;;) {
            uint32_t child = root * 2U + 1U;
            if (child >= end) break;
            if (child + 1U < end && a[child] < a[child + 1U]) child++;
            if (a[root] < a[child]) {
                uint64_t t2 = a[root];
                a[root] = a[child];
                a[child] = t2;
                root = child;
            } else {
                break;
            }
        }
    }
}

double hw_bench_batch(hw_engine_t *eng,
                      const uint8_t *flat_pkts,
                      const uint32_t *offsets,
                      const uint32_t *lens,
                      const uint8_t *dirs,
                      uint32_t count,
                      uint64_t *p50_ns,
                      uint64_t *p95_ns,
                      uint64_t *p99_ns) {
    if (!eng || !flat_pkts || !offsets || !lens || !dirs || count == 0U) {
        if (p50_ns) *p50_ns = 0;
        if (p95_ns) *p95_ns = 0;
        if (p99_ns) *p99_ns = 0;
        return 0.0;
    }

    /* Calibrate clock_gettime overhead once */
    uint64_t cal0 = hw_monotonic_ns();
    volatile uint64_t sink = 0;
    for (int i = 0; i < 64; ++i) {
        sink ^= hw_monotonic_ns();
    }
    uint64_t cal1 = hw_monotonic_ns();
    uint64_t clk_ovh = (cal1 > cal0) ? ((cal1 - cal0) / 64U) : 0ULL;
    (void)sink;

    /* Fixed stack sample buffer (up to 2048 evenly spaced samples; zero malloc) */
    uint64_t samples[2048];
    uint32_t n_samples = 0;
    uint32_t stride = (count > 2048U) ? (count / 2048U) : 1U;

    uint64_t sim_base_ns = 1000000000000ULL;
    volatile uint32_t acc = 0;

    uint64_t t_start = hw_monotonic_ns();
    for (uint32_t i = 0; i < count; ++i) {
        uint64_t now_ns = sim_base_ns + (uint64_t)i * 1000ULL;
        const uint8_t *p = flat_pkts + offsets[i];
        uint32_t l = lens[i];
        uint8_t d = dirs[i];

        if ((i % stride) == 0U && n_samples < 2048U) {
            uint64_t s0 = hw_monotonic_ns();
            hw_verdict_t v = hw_process_packet(eng, p, l, now_ns, d, 0);
            uint64_t s1 = hw_monotonic_ns();
            acc ^= (uint32_t)v.action + v.reason;
            uint64_t dt = (s1 > s0) ? (s1 - s0) : 1ULL;
            samples[n_samples++] = (dt > clk_ovh) ? (dt - clk_ovh) : 1ULL;
        } else {
            hw_verdict_t v = hw_process_packet(eng, p, l, now_ns, d, 0);
            acc ^= (uint32_t)v.action + v.reason;
        }
    }
    uint64_t t_end = hw_monotonic_ns();
    (void)acc;

    if (n_samples > 0U) {
        hw_heapsort_u64(samples, n_samples);
        if (p50_ns) *p50_ns = samples[(n_samples * 50U) / 100U];
        if (p95_ns) *p95_ns = samples[(n_samples * 95U) / 100U];
        if (p99_ns) *p99_ns = samples[(n_samples * 99U) / 100U];
    }

    uint64_t elapsed_ns = (t_end > t_start) ? (t_end - t_start) : 1ULL;
    /* Subtract sampling clock overhead from total elapsed for true Mpps */
    uint64_t sample_ovh_total = (uint64_t)n_samples * 2ULL * clk_ovh;
    if (elapsed_ns > sample_ovh_total + 1000ULL) {
        elapsed_ns -= sample_ovh_total;
    }
    return ((double)count * 1000.0) / (double)elapsed_ns; /* Mpps */
}

/* =========================================================================
 * Human-Readable Enum Name Helpers
 * ========================================================================= */

const char *hw_action_name(uint8_t action) {
    switch (action) {
        case HW_ACT_PASS:                 return "PASS";
        case HW_ACT_DROP:                 return "DROP";
        case HW_ACT_SYN_COOKIE_CHALLENGE: return "SYN_COOKIE_CHALLENGE";
        default:                          return "UNKNOWN";
    }
}

const char *hw_reason_name(uint16_t reason) {
    switch (reason) {
        case HW_REASON_OK:                   return "OK";
        case HW_REASON_BENIGN_RETRANS:       return "BENIGN_RETRANS";
        case HW_REASON_FRAG_BUFFERED:        return "FRAG_BUFFERED";
        case HW_REASON_SYNCOOKIE_CHALLENGE:  return "SYNCOOKIE_CHALLENGE";
        case HW_REASON_SYNCOOKIE_PROMOTED:   return "SYNCOOKIE_PROMOTED";
        case HW_REASON_IP_TRUNCATED:         return "IP_TRUNCATED";
        case HW_REASON_IP_BAD_VERSION:       return "IP_BAD_VERSION";
        case HW_REASON_IP_BAD_IHL:           return "IP_BAD_IHL";
        case HW_REASON_IP_BAD_LEN:           return "IP_BAD_LEN";
        case HW_REASON_IP_BAD_CHECKSUM:      return "IP_BAD_CHECKSUM";
        case HW_REASON_IP_BAD_TTL:           return "IP_BAD_TTL";
        case HW_REASON_FRAG_TINY:            return "FRAG_TINY";
        case HW_REASON_FRAG_OVERLAP:         return "FRAG_OVERLAP";
        case HW_REASON_FRAG_TOO_MANY:        return "FRAG_TOO_MANY";
        case HW_REASON_FRAG_OVERSIZE:        return "FRAG_OVERSIZE";
        case HW_REASON_FRAG_MALFORMED:       return "FRAG_MALFORMED";
        case HW_REASON_FRAG_POISONED:        return "FRAG_POISONED";
        case HW_REASON_FRAG_TABLE_FULL:      return "FRAG_TABLE_FULL";
        case HW_REASON_IPV6_RH0:             return "IPV6_RH0";
        case HW_REASON_IPV6_EXT_TOO_DEEP:    return "IPV6_EXT_TOO_DEEP";
        case HW_REASON_IPV6_EXT_LOOP:        return "IPV6_EXT_LOOP";
        case HW_REASON_IPV6_EXT_ORDER:       return "IPV6_EXT_ORDER";
        case HW_REASON_IPV6_EXT_MALFORMED:   return "IPV6_EXT_MALFORMED";
        case HW_REASON_IPV6_ATOMIC_FRAG:     return "IPV6_ATOMIC_FRAG";
        case HW_REASON_IPV6_PAD_ABUSE:       return "IPV6_PAD_ABUSE";
        case HW_REASON_IPV6_V4MAPPED:        return "IPV6_V4MAPPED";
        case HW_REASON_TCP_BAD_OFFSET:       return "TCP_BAD_OFFSET";
        case HW_REASON_TCP_BAD_PORT:         return "TCP_BAD_PORT";
        case HW_REASON_TCP_BAD_CHECKSUM:     return "TCP_BAD_CHECKSUM";
        case HW_REASON_TCP_BAD_FLAGS:        return "TCP_BAD_FLAGS";
        case HW_REASON_TCP_BAD_OPTIONS:      return "TCP_BAD_OPTIONS";
        case HW_REASON_TCP_SYN_DATA:         return "TCP_SYN_DATA";
        case HW_REASON_TCP_NO_STATE:         return "TCP_NO_STATE";
        case HW_REASON_TCP_STATE_VIOLATION:  return "TCP_STATE_VIOLATION";
        case HW_REASON_TCP_BAD_ACK:          return "TCP_BAD_ACK";
        case HW_REASON_TCP_OUT_OF_WINDOW:    return "TCP_OUT_OF_WINDOW";
        case HW_REASON_TCP_PAWS_FAIL:        return "TCP_PAWS_FAIL";
        case HW_REASON_RFC5961_RST_INJECT:   return "RFC5961_RST_INJECT";
        case HW_REASON_RFC5961_SYN_INJECT:   return "RFC5961_SYN_INJECT";
        case HW_REASON_TCP_OVERLAP_CONFLICT: return "TCP_OVERLAP_CONFLICT";
        case HW_REASON_TTL_CHAFF:            return "TTL_CHAFF";
        case HW_REASON_TCP_MD5_CHAFF:        return "TCP_MD5_CHAFF";
        case HW_REASON_TCP_ZWP_ABUSE:        return "TCP_ZWP_ABUSE";
        case HW_REASON_TCP_DESYNC:           return "TCP_DESYNC";
        case HW_REASON_SYNCOOKIE_INVALID:    return "SYNCOOKIE_INVALID";
        case HW_REASON_UDP_BAD_LEN:          return "UDP_BAD_LEN";
        case HW_REASON_UDP_BAD_PORT:         return "UDP_BAD_PORT";
        case HW_REASON_UDP_BAD_CHECKSUM:     return "UDP_BAD_CHECKSUM";
        case HW_REASON_ICMP_BAD_LEN:         return "ICMP_BAD_LEN";
        case HW_REASON_ICMP_BAD_CHECKSUM:    return "ICMP_BAD_CHECKSUM";
        case HW_REASON_ICMP_REDIRECT:        return "ICMP_REDIRECT";
        case HW_REASON_ICMP_OVERSIZED:       return "ICMP_OVERSIZED";
        case HW_REASON_ICMP_UNSOLICITED_ERR: return "ICMP_UNSOLICITED_ERR";
        case HW_REASON_ICMP_INVALID:         return "ICMP_INVALID";
        case HW_REASON_TABLE_PRESSURE:       return "TABLE_PRESSURE";
        default:                             return "UNKNOWN";
    }
}
