/*
 * HearthWall Pillar D — Feed-Independent Statistical Traffic-Anomaly &
 * Network-Topology Guard Engine (HearthAV Research Branch 3, Cycle 5: H7 & H8)
 *
 * Compile:
 *   gcc -O3 -std=c11 -Wall -Wextra -Werror -fPIC -shared \
 *       hw_apt_behavior.c -o libhw_behavior.so -lm
 */

#define _POSIX_C_SOURCE 200809L

#include "hw_apt_behavior.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* =========================================================================
 * Compile-Time Constants & Internal Fixed-Slab Structures
 * ========================================================================= */

#define HW_PI               3.14159265358979323846
#define HW_TWO_PI           6.28318530717958647692
#define HW_LN2              0.69314718055994530942

#define HW_WIN_1M_SEC       60.0
#define HW_WIN_15M_SEC      900.0
#define HW_WIN_6H_SEC       21600.0

#define HW_EW_PAIR_SLOTS    32U
#define HW_EW_WIN_NS        60000000000ULL   /* 60 s fast east-west fan-out window */
#define HW_EW_SLOW_WIN_NS   900000000000ULL  /* 15 m sliding slow east-west window */
#define HW_ARP_REQ_TTL_NS   5000000000ULL    /* 5 s ARP solicitation window */

#define HW_GW_IFACE_SLOTS   32U
#define HW_GW_MACS_PER_IF   4U

#define HW_DST_TRACK_SLOTS  16U

/* Internal ring flags */
#define HW_RING_FLAG_BEACON_ALERTED  (1U << 0)
#define HW_RING_FLAG_BEACON_BLOCKED  (1U << 1)

/* Exact per-lineage aggregate state: volume, covert channels & east-west fan-out */
typedef struct hw_ew_pair_entry {
    uint64_t ts_ns;
    uint32_t host_hash;
    uint16_t dst_port;
    uint8_t  is_admin;
    uint8_t  failed;
} hw_ew_pair_entry_t; /* 16 bytes */

typedef struct hw_lineage_state {
    uint64_t lineage_id;
    uint64_t last_seen_ns;
    uint8_t  occupied;
    uint8_t  cap_class;
    uint8_t  prov_tier;
    uint8_t  pad0;
    uint32_t taint_mask;

    /* Module 2: Sliding 3-window byte & packet accumulators (1m, 15m, 6h) */
    uint64_t win_last_ns;
    double   win_out_bytes[3];
    double   win_in_bytes[3];
    double   win_out_pkts[3];
    double   win_in_pkts[3];

    /* Module 2: Covert channel counters */
    uint32_t icmp_oversize_cnt;
    uint32_t icmp_asym_cnt;
    uint32_t icmp_high_ent_cnt;
    uint32_t quic_pad_pkts;
    uint64_t quic_pad_bytes_out;
    uint64_t quic_pad_bytes_in;

    /* Module 1: Recent distinct destination keys for multi-dst tracking */
    uint64_t recent_dst_keys[HW_DST_TRACK_SLOTS];
    uint32_t distinct_dst_count;
    uint32_t dst_cursor;

    /* Module 4: East-west fan-out & failure tracking */
    uint64_t ew_win_start_ns;
    uint32_t ew_total_conns;
    uint32_t ew_failed_conns;
    uint32_t ew_admin_conns;
    uint32_t ew_pair_cursor;
    hw_ew_pair_entry_t ew_pairs[HW_EW_PAIR_SLOTS];
} hw_lineage_state_t;

/* Module 3: Stateful per-flow interactive turn tracker */
typedef struct hw_shell_flow {
    uint64_t flow_id;
    uint64_t lineage_id;
    uint64_t first_ts_ns;
    uint64_t last_ts_ns;
    uint64_t last_flip_ts_ns;
    uint32_t last_len;
    uint32_t taint_mask;
    uint32_t flags;
    uint32_t alt_turns;        /* Qualifying alternating interactive turns */
    uint32_t think_gaps;       /* Gaps in [100ms, 30s] */
    uint32_t fast_echo_turns;  /* Quick echo/response turns [1ms, 250ms] */
    uint32_t total_flips;      /* All direction flips */
    uint32_t same_dir_run;     /* Consecutive same-direction frames */
    uint32_t multiplex_bursts; /* High-run bursts typical of HTTP/2 */
    uint32_t total_frames;
    uint16_t dst_port;
    uint8_t  occupied;
    uint8_t  last_dir;
    uint8_t  cap_class;
    uint8_t  prov_tier;
    uint8_t  pad0[2];
    float    last_score;
    uint32_t same_dir_bytes;
} hw_shell_flow_t;

/* Module 4: Bounded (iface, ip -> mac, is_gateway) 1,024-slot neighbor table */
typedef struct hw_neighbor_entry {
    uint64_t key_hash;
    uint64_t last_seen_ns;
    uint64_t pending_req_ns;
    uint32_t iface_id;
    uint32_t flap_count;
    uint8_t  ip[16];
    uint8_t  mac[6];
    uint8_t  family;
    uint8_t  occupied;
    uint8_t  is_gateway;
    uint8_t  pinned;
    uint8_t  pad0[6];
} hw_neighbor_entry_t; /* 64 bytes exact */

_Static_assert(sizeof(hw_neighbor_entry_t) == 64, "64B neighbor entry");

/* Per-interface gateway MAC registry for O(1) IPv6 RA validation */
typedef struct hw_gw_iface {
    uint32_t iface_id;
    uint8_t  occupied;
    uint8_t  mac_count;
    uint8_t  pad0[2];
    uint8_t  macs[HW_GW_MACS_PER_IF][6];
} hw_gw_iface_t;

/* Top-level fixed-slab engine structure (<= 12 MiB enforced by _Static_assert) */
struct hw_beh_engine {
    uint32_t cfg_flags;
    uint32_t pad0;
    uint64_t k0;
    uint64_t k1;
    hw_beh_stats_t stats;

    hw_beacon_ring_t    pair_rings[HW_BEH_PAIR_RING_SLOTS];  /* 4,096 * 1024 = 4.0 MiB */
    hw_beacon_ring_t    agg_rings[HW_BEH_AGG_RING_SLOTS];    /* 1,024 * 1024 = 1.0 MiB */
    hw_lineage_state_t  lineages[HW_BEH_LINEAGE_SLOTS];      /* 1,024 * ~800 = 0.8 MiB */
    hw_shell_flow_t     shell_flows[HW_BEH_SHELL_SLOTS];     /* 4,096 * ~104 = 0.4 MiB */
    hw_neighbor_entry_t neighbors[HW_BEH_NEIGHBOR_SLOTS];    /* 1,024 * 64   = 64 KiB  */
    hw_gw_iface_t       gw_ifaces[HW_GW_IFACE_SLOTS];        /* 32 * 32      = 1 KiB   */
};

_Static_assert(sizeof(struct hw_beh_engine) <= HW_BEH_SLAB_MAX_BYTES,
               "HearthWall Pillar D slab must be <= 12 MiB");

/* =========================================================================
 * SipHash-2-4 (Keyed O(1) Hashing — Resistant to Hash-Collision Eviction)
 * ========================================================================= */

static inline uint64_t rotl64(uint64_t x, int b) {
    return (x << b) | (x >> (64 - b));
}

#define SIPROUND() do {                     \
    v0 += v1; v1 = rotl64(v1, 13); v1 ^= v0; \
    v0 = rotl64(v0, 32);                    \
    v2 += v3; v3 = rotl64(v3, 16); v3 ^= v2; \
    v0 += v3; v3 = rotl64(v3, 21); v3 ^= v0; \
    v2 += v1; v1 = rotl64(v1, 17); v1 ^= v2; \
    v2 = rotl64(v2, 32);                    \
} while (0)

static uint64_t siphash24(uint64_t k0, uint64_t k1, const uint8_t *in, size_t inlen) {
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;
    uint64_t b = ((uint64_t)inlen) << 56;
    const uint8_t *end = in + (inlen - (inlen & 7U));

    for (; in != end; in += 8) {
        uint64_t m = ((uint64_t)in[0]) |
                     ((uint64_t)in[1] << 8) |
                     ((uint64_t)in[2] << 16) |
                     ((uint64_t)in[3] << 24) |
                     ((uint64_t)in[4] << 32) |
                     ((uint64_t)in[5] << 40) |
                     ((uint64_t)in[6] << 48) |
                     ((uint64_t)in[7] << 56);
        v3 ^= m;
        SIPROUND();
        SIPROUND();
        v0 ^= m;
    }

    switch (inlen & 7U) {
        case 7: b |= ((uint64_t)in[6]) << 48; /* fall through */
        case 6: b |= ((uint64_t)in[5]) << 40; /* fall through */
        case 5: b |= ((uint64_t)in[4]) << 32; /* fall through */
        case 4: b |= ((uint64_t)in[3]) << 24; /* fall through */
        case 3: b |= ((uint64_t)in[2]) << 16; /* fall through */
        case 2: b |= ((uint64_t)in[1]) << 8;  /* fall through */
        case 1: b |= ((uint64_t)in[0]);       /* fall through */
        case 0: break;
    }

    v3 ^= b;
    SIPROUND();
    SIPROUND();
    v0 ^= b;

    v2 ^= 0xffULL;
    SIPROUND();
    SIPROUND();
    SIPROUND();
    SIPROUND();

    return v0 ^ v1 ^ v2 ^ v3;
}

static inline uint64_t hash_u64_pair(uint64_t k0, uint64_t k1, uint64_t a, uint64_t b) {
    uint8_t buf[16];
    memcpy(buf, &a, 8);
    memcpy(buf + 8, &b, 8);
    return siphash24(k0, k1, buf, sizeof(buf));
}

static inline uint64_t hash_u64(uint64_t k0, uint64_t k1, uint64_t a) {
    uint8_t buf[8];
    memcpy(buf, &a, 8);
    return siphash24(k0, k1, buf, sizeof(buf));
}

static inline uint64_t hash_dst_key(uint64_t k0, uint64_t k1,
                                    uint8_t family, const uint8_t ip[16], uint16_t port) {
    uint8_t buf[20];
    memset(buf, 0, sizeof(buf));
    buf[0] = family;
    buf[1] = (uint8_t)(port >> 8);
    buf[2] = (uint8_t)(port & 0xffU);
    if (family == HW_BEH_AF_INET) {
        memcpy(buf + 4, ip, 4);
    } else {
        memcpy(buf + 4, ip, 16);
    }
    uint64_t h = siphash24(k0, k1, buf, sizeof(buf));
    return (h == 0ULL) ? 1ULL : h;
}

/* =========================================================================
 * IP Canonicalization (IPv4-Mapped IPv6) & Topology Scope Classifier (H8)
 * ========================================================================= */

static void canonicalize_ip(uint8_t family, const uint8_t in_ip[16],
                            uint8_t *out_family, uint8_t out_ip[16], uint8_t *was_mapped) {
    memset(out_ip, 0, 16);
    *was_mapped = 0;

    if (family == HW_BEH_AF_INET6) {
        int zero_0_7 = 1;
        for (int i = 0; i < 8; i++) {
            if (in_ip[i] != 0) {
                zero_0_7 = 0;
                break;
            }
        }
        /* 1. RFC 4291 IPv4-mapped IPv6 prefix ::ffff:0:0/96 */
        if (zero_0_7 && in_ip[8] == 0 && in_ip[9] == 0 &&
            in_ip[10] == 0xffU && in_ip[11] == 0xffU) {
            *out_family = HW_BEH_AF_INET;
            memcpy(out_ip, in_ip + 12, 4);
            *was_mapped = 1;
            return;
        }
        /* 2. RFC 2765 SIIT IPv4-translated IPv6 prefix ::ffff:0:0:0/96 */
        if (zero_0_7 && in_ip[8] == 0xffU && in_ip[9] == 0xffU &&
            in_ip[10] == 0 && in_ip[11] == 0) {
            *out_family = HW_BEH_AF_INET;
            memcpy(out_ip, in_ip + 12, 4);
            *was_mapped = 1;
            return;
        }
        /* 3. RFC 4291 deprecated IPv4-compatible IPv6 ::a.b.c.d (exclude :: and ::1) */
        if (zero_0_7 && in_ip[8] == 0 && in_ip[9] == 0 &&
            in_ip[10] == 0 && in_ip[11] == 0 && in_ip[12] != 0) {
            *out_family = HW_BEH_AF_INET;
            memcpy(out_ip, in_ip + 12, 4);
            *was_mapped = 1;
            return;
        }
        /* 4. RFC 6052 Well-Known NAT64 prefix 64:ff9b::/96 */
        if (in_ip[0] == 0x00U && in_ip[1] == 0x64U &&
            in_ip[2] == 0xffU && in_ip[3] == 0x9bU) {
            int zero_4_11 = 1;
            for (int i = 4; i < 12; i++) {
                if (in_ip[i] != 0) {
                    zero_4_11 = 0;
                    break;
                }
            }
            if (zero_4_11) {
                *out_family = HW_BEH_AF_INET;
                memcpy(out_ip, in_ip + 12, 4);
                *was_mapped = 1;
                return;
            }
        }
        *out_family = HW_BEH_AF_INET6;
        memcpy(out_ip, in_ip, 16);
        return;
    }

    *out_family = HW_BEH_AF_INET;
    memcpy(out_ip, in_ip, 4);
}

static uint8_t classify_canonical_ip(uint8_t fam, const uint8_t ip[16]) {
    if (fam == HW_BEH_AF_INET) {
        uint8_t a = ip[0], b = ip[1], c = ip[2], d = ip[3];
        /* Cloud metadata endpoints (AWS/GCP/Azure/ECS/Alibaba) */
        if ((a == 169 && b == 254 && c == 169 && d == 254) ||
            (a == 169 && b == 254 && c == 170 && d == 2)   ||
            (a == 168 && b == 63  && c == 129 && d == 16)  ||
            (a == 100 && b == 100 && c == 100 && d == 200)) {
            return HW_SCOPE_CLOUD_METADATA;
        }
        if (a == 127) {
            return HW_SCOPE_LOOPBACK;
        }
        if (a == 169 && b == 254) {
            return HW_SCOPE_LINK_LOCAL;
        }
        if (a == 10 || (a == 172 && (b >= 16 && b <= 31)) || (a == 192 && b == 168)) {
            return HW_SCOPE_INTERNAL_LAN;
        }
        if (a == 100 && (b >= 64 && b <= 127)) {
            return HW_SCOPE_CGNAT_MESH;
        }
        if (a >= 224 && a <= 239) {
            return HW_SCOPE_MULTICAST;
        }
        return HW_SCOPE_PUBLIC_WAN;
    }

    /* Native IPv6 */
    /* AWS IPv6 IMDS: fd00:ec2::254 */
    static const uint8_t aws_v6_imds[16] = {
        0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54
    };
    if (memcmp(ip, aws_v6_imds, 16) == 0) {
        return HW_SCOPE_CLOUD_METADATA;
    }
    /* ::1 loopback */
    int all_zero_15 = 1;
    for (int i = 0; i < 15; i++) {
        if (ip[i] != 0) {
            all_zero_15 = 0;
            break;
        }
    }
    if (all_zero_15 && ip[15] == 1) {
        return HW_SCOPE_LOOPBACK;
    }
    /* fe80::/10 link-local */
    if (ip[0] == 0xfeU && (ip[1] & 0xc0U) == 0x80U) {
        return HW_SCOPE_LINK_LOCAL;
    }
    /* fc00::/7 ULA */
    if ((ip[0] & 0xfeU) == 0xfcU) {
        return HW_SCOPE_INTERNAL_LAN;
    }
    /* ff00::/8 multicast */
    if (ip[0] == 0xffU) {
        return HW_SCOPE_MULTICAST;
    }
    return HW_SCOPE_PUBLIC_WAN;
}

uint8_t hw_beh_classify_ip(uint8_t family, const uint8_t ip[16]) {
    if (!ip) return HW_SCOPE_PUBLIC_WAN;
    uint8_t cfam = HW_BEH_AF_INET;
    uint8_t cip[16];
    uint8_t mapped = 0;
    canonicalize_ip(family, ip, &cfam, cip, &mapped);
    return classify_canonical_ip(cfam, cip);
}

/* =========================================================================
 * Fixed-Slab 4-Way Set-Associative Table Lookups (Zero malloc)
 * ========================================================================= */

static hw_beacon_ring_t *lookup_or_alloc_pair_ring(hw_beh_engine_t *eng,
                                                   uint64_t lineage_id,
                                                   uint64_t dst_key,
                                                   uint64_t now_ns,
                                                   int create) {
    uint64_t h = hash_u64_pair(eng->k0, eng->k1, lineage_id, dst_key);
    uint32_t bucket = (uint32_t)(h & (HW_BEH_PAIR_RING_BUCKETS - 1U));
    uint32_t base = bucket * HW_BEH_RING_WAYS;

    hw_beacon_ring_t *empty = NULL;
    hw_beacon_ring_t *lru = &eng->pair_rings[base];

    for (uint32_t w = 0; w < HW_BEH_RING_WAYS; w++) {
        hw_beacon_ring_t *r = &eng->pair_rings[base + w];
        if (r->occupied) {
            if (r->lineage_id == lineage_id && r->dst_key == dst_key) {
                return r;
            }
            if (r->last_ts_ns < lru->last_ts_ns) {
                lru = r;
            }
        } else if (!empty) {
            empty = r;
        }
    }

    if (!create) return NULL;

    hw_beacon_ring_t *slot = empty ? empty : lru;
    memset(slot, 0, sizeof(*slot));
    slot->lineage_id = lineage_id;
    slot->dst_key = dst_key;
    slot->first_ts_ns = now_ns;
    slot->last_ts_ns = now_ns;
    slot->win_last_ns = now_ns;
    slot->occupied = 1;
    slot->is_aggregate = 0;
    slot->martingale = 1.0;
    slot->last_pvalue = 1.0f;
    return slot;
}

static hw_beacon_ring_t *lookup_or_alloc_agg_ring(hw_beh_engine_t *eng,
                                                  uint64_t lineage_id,
                                                  uint64_t now_ns,
                                                  int create) {
    uint64_t h = hash_u64(eng->k0, eng->k1, lineage_id);
    uint32_t bucket = (uint32_t)(h & (HW_BEH_AGG_RING_BUCKETS - 1U));
    uint32_t base = bucket * HW_BEH_RING_WAYS;

    hw_beacon_ring_t *empty = NULL;
    hw_beacon_ring_t *lru = &eng->agg_rings[base];

    for (uint32_t w = 0; w < HW_BEH_RING_WAYS; w++) {
        hw_beacon_ring_t *r = &eng->agg_rings[base + w];
        if (r->occupied) {
            if (r->lineage_id == lineage_id) {
                return r;
            }
            if (r->last_ts_ns < lru->last_ts_ns) {
                lru = r;
            }
        } else if (!empty) {
            empty = r;
        }
    }

    if (!create) return NULL;

    hw_beacon_ring_t *slot = empty ? empty : lru;
    memset(slot, 0, sizeof(*slot));
    slot->lineage_id = lineage_id;
    slot->dst_key = 0;
    slot->first_ts_ns = now_ns;
    slot->last_ts_ns = now_ns;
    slot->win_last_ns = now_ns;
    slot->occupied = 1;
    slot->is_aggregate = 1;
    slot->martingale = 1.0;
    slot->last_pvalue = 1.0f;
    return slot;
}

static hw_lineage_state_t *lookup_or_alloc_lineage(hw_beh_engine_t *eng,
                                                   uint64_t lineage_id,
                                                   uint64_t now_ns,
                                                   int create) {
    uint64_t h = hash_u64(eng->k0, eng->k1, lineage_id);
    uint32_t bucket = (uint32_t)(h & (HW_BEH_LINEAGE_BUCKETS - 1U));
    uint32_t base = bucket * HW_BEH_RING_WAYS;

    hw_lineage_state_t *empty = NULL;
    hw_lineage_state_t *lru = &eng->lineages[base];

    for (uint32_t w = 0; w < HW_BEH_RING_WAYS; w++) {
        hw_lineage_state_t *st = &eng->lineages[base + w];
        if (st->occupied) {
            if (st->lineage_id == lineage_id) {
                return st;
            }
            if (st->last_seen_ns < lru->last_seen_ns) {
                lru = st;
            }
        } else if (!empty) {
            empty = st;
        }
    }

    if (!create) return NULL;

    hw_lineage_state_t *slot = empty ? empty : lru;
    memset(slot, 0, sizeof(*slot));
    slot->lineage_id = lineage_id;
    slot->last_seen_ns = now_ns;
    slot->win_last_ns = now_ns;
    slot->ew_win_start_ns = now_ns;
    slot->occupied = 1;
    return slot;
}

static hw_shell_flow_t *lookup_or_alloc_shell(hw_beh_engine_t *eng,
                                              uint64_t flow_id,
                                              uint64_t lineage_id,
                                              uint64_t now_ns) {
    uint64_t h = hash_u64(eng->k0, eng->k1, flow_id);
    uint32_t bucket = (uint32_t)(h & (HW_BEH_SHELL_BUCKETS - 1U));
    uint32_t base = bucket * HW_BEH_RING_WAYS;

    hw_shell_flow_t *empty = NULL;
    hw_shell_flow_t *lru = &eng->shell_flows[base];

    for (uint32_t w = 0; w < HW_BEH_RING_WAYS; w++) {
        hw_shell_flow_t *f = &eng->shell_flows[base + w];
        if (f->occupied) {
            if (f->flow_id == flow_id) {
                return f;
            }
            if (f->last_ts_ns < lru->last_ts_ns) {
                lru = f;
            }
        } else if (!empty) {
            empty = f;
        }
    }

    hw_shell_flow_t *slot = empty ? empty : lru;
    memset(slot, 0, sizeof(*slot));
    slot->flow_id = flow_id;
    slot->lineage_id = lineage_id;
    slot->first_ts_ns = now_ns;
    slot->last_ts_ns = now_ns;
    slot->last_flip_ts_ns = now_ns;
    slot->occupied = 1;
    return slot;
}

static hw_neighbor_entry_t *lookup_or_alloc_neighbor(hw_beh_engine_t *eng,
                                                     uint32_t iface_id,
                                                     uint8_t cfam,
                                                     const uint8_t cip[16],
                                                     uint64_t now_ns,
                                                     int create) {
    uint8_t keybuf[24];
    memset(keybuf, 0, sizeof(keybuf));
    memcpy(keybuf, &iface_id, 4);
    keybuf[4] = cfam;
    memcpy(keybuf + 8, cip, 16);
    uint64_t h = siphash24(eng->k0, eng->k1, keybuf, sizeof(keybuf));
    uint32_t bucket = (uint32_t)(h & (HW_BEH_NEIGHBOR_BUCKETS - 1U));
    uint32_t base = bucket * HW_BEH_RING_WAYS;

    hw_neighbor_entry_t *empty = NULL;
    hw_neighbor_entry_t *lru = NULL;

    for (uint32_t w = 0; w < HW_BEH_RING_WAYS; w++) {
        hw_neighbor_entry_t *e = &eng->neighbors[base + w];
        if (e->occupied) {
            if (e->iface_id == iface_id && e->family == cfam &&
                memcmp(e->ip, cip, 16) == 0) {
                return e;
            }
            /* Prefer evicting non-gateway / non-pinned entries first */
            if (!lru) {
                lru = e;
            } else {
                int e_prio = (e->is_gateway ? 2 : 0) + (e->pinned ? 1 : 0);
                int l_prio = (lru->is_gateway ? 2 : 0) + (lru->pinned ? 1 : 0);
                if (e_prio < l_prio || (e_prio == l_prio && e->last_seen_ns < lru->last_seen_ns)) {
                    lru = e;
                }
            }
        } else if (!empty) {
            empty = e;
        }
    }

    if (!create) return NULL;

    hw_neighbor_entry_t *slot = empty ? empty : lru;
    memset(slot, 0, sizeof(*slot));
    slot->key_hash = h;
    slot->iface_id = iface_id;
    slot->family = cfam;
    memcpy(slot->ip, cip, 16);
    slot->last_seen_ns = now_ns;
    slot->occupied = 1;
    return slot;
}

/* =========================================================================
 * Sliding 3-Window Decay Helper (1m, 15m, 6h) & PCR
 * ========================================================================= */

static inline double compute_pcr(double out_b, double in_b) {
    double tot = out_b + in_b;
    if (tot < 1.0) return 0.0;
    return (out_b - in_b) / (tot + 1.0);
}

static void decay_lineage_windows(hw_lineage_state_t *st, uint64_t now_ns) {
    if (now_ns <= st->win_last_ns) return;
    double dt_sec = (double)(now_ns - st->win_last_ns) * 1e-9;
    static const double half_lives[3] = { HW_WIN_1M_SEC, HW_WIN_15M_SEC, HW_WIN_6H_SEC };

    for (int w = 0; w < 3; w++) {
        if (dt_sec > half_lives[w] * 14.0) {
            st->win_out_bytes[w] = 0.0;
            st->win_in_bytes[w] = 0.0;
            st->win_out_pkts[w] = 0.0;
            st->win_in_pkts[w] = 0.0;
        } else if (dt_sec > 0.001) {
            double alpha = exp(-HW_LN2 * dt_sec / half_lives[w]);
            st->win_out_bytes[w] *= alpha;
            st->win_in_bytes[w]  *= alpha;
            st->win_out_pkts[w]  *= alpha;
            st->win_in_pkts[w]   *= alpha;
        }
    }
    st->win_last_ns = now_ns;
}

static void update_ring_windows(hw_beacon_ring_t *r, uint64_t now_ns,
                                uint32_t bytes_out, uint32_t bytes_in) {
    static const double half_lives[3] = { HW_WIN_1M_SEC, HW_WIN_15M_SEC, HW_WIN_6H_SEC };
    if (now_ns > r->win_last_ns) {
        double dt_sec = (double)(now_ns - r->win_last_ns) * 1e-9;
        for (int w = 0; w < 3; w++) {
            if (dt_sec > half_lives[w] * 14.0) {
                r->win_out[w] = 0;
                r->win_in[w] = 0;
            } else if (dt_sec > 0.01) {
                double alpha = exp(-HW_LN2 * dt_sec / half_lives[w]);
                r->win_out[w] = (uint64_t)((double)r->win_out[w] * alpha);
                r->win_in[w]  = (uint64_t)((double)r->win_in[w]  * alpha);
            }
        }
        r->win_last_ns = now_ns;
    }
    for (int w = 0; w < 3; w++) {
        r->win_out[w] += (uint64_t)bytes_out;
        r->win_in[w]  += (uint64_t)bytes_in;
    }
}

/* =========================================================================
 * Module 1: Pure-C11 Statistical Periodicity Engine (H7)
 *   - IAT CV & Trimmed CV
 *   - Robust Quartile Coefficient of Dispersion (QCD)
 *   - Quantized Lag Autocorrelation (ACF)
 *   - Harmonic / Lomb-Scargle + Bartlett Periodogram PMR
 *   - Payload Size Consistency + Decayed Wald SPRT + Vovk Power Martingale
 * ========================================================================= */

static void insertion_sort_d(double *arr, int n) {
    for (int i = 1; i < n; i++) {
        double key = arr[i];
        int j = i - 1;
        while (j >= 0 && arr[j] > key) {
            arr[j + 1] = arr[j];
            j--;
        }
        arr[j + 1] = key;
    }
}

static double percentile_sorted(const double *sorted, int n, double p) {
    if (n <= 0) return 0.0;
    if (n == 1) return sorted[0];
    double idx = p * (double)(n - 1);
    int lo = (int)floor(idx);
    int hi = (int)ceil(idx);
    if (lo < 0) lo = 0;
    if (hi >= n) hi = n - 1;
    double frac = idx - (double)lo;
    return sorted[lo] * (1.0 - frac) + sorted[hi] * frac;
}

static void record_ring_sample(hw_beacon_ring_t *r,
                               uint64_t now_ns,
                               uint32_t bytes_out,
                               uint32_t bytes_in,
                               uint16_t dst_port,
                               uint8_t cap_class,
                               uint8_t prov_tier,
                               uint32_t taint_mask,
                               uint32_t evt_flags) {
    uint32_t dt_ms = 0;
    int has_dt = 0;

    if (r->count > 0 && now_ns >= r->last_ts_ns) {
        uint64_t delta_ns = now_ns - r->last_ts_ns;
        uint64_t ms = (delta_ns + 500000ULL) / 1000000ULL;
        if (delta_ns > 0 && ms == 0) ms = 1;
        if (ms > UINT32_MAX) ms = UINT32_MAX;
        dt_ms = (uint32_t)ms;
        has_dt = 1;
    }

    uint16_t idx = r->head & (HW_BEH_RING_SAMPLES - 1U);
    r->dt_ms[idx] = dt_ms;
    r->bytes_out[idx] = bytes_out;
    r->bytes_in[idx] = bytes_in;
    r->sample_flags[idx] = (uint8_t)(
        (has_dt ? 0x01U : 0x00U) |
        ((evt_flags & HW_EVT_FLAG_WEBSOCKET) ? 0x02U : 0x00U) |
        ((evt_flags & HW_EVT_FLAG_QUIC) ? 0x04U : 0x00U) |
        ((evt_flags & HW_EVT_FLAG_TLS) ? 0x08U : 0x00U)
    );
    r->head = (uint16_t)((idx + 1U) & (HW_BEH_RING_SAMPLES - 1U));
    r->count++;
    if (now_ns >= r->last_ts_ns) {
        r->last_ts_ns = now_ns;
    }
    r->dst_port = dst_port;
    r->cap_class = cap_class;
    r->prov_tier = prov_tier;
    r->taint_mask |= taint_mask;
    r->total_bytes_out += (uint64_t)bytes_out;
    r->total_bytes_in  += (uint64_t)bytes_in;

    /* Running O(1) Welford IAT mean & variance */
    if (has_dt && dt_ms > 0) {
        double x = (double)dt_ms;
        double n_obs = (double)(r->count - 1U);
        double delta = x - r->welford_mean_ms;
        r->welford_mean_ms += delta / n_obs;
        double delta2 = x - r->welford_mean_ms;
        r->welford_m2_ms += delta * delta2;
    }

    update_ring_windows(r, now_ns, bytes_out, bytes_in);
}

static int is_benign_periodic_exempt(const hw_beacon_ring_t *r, uint8_t l4_proto,
                                     double mean_out, double mean_in) {
    /* Any taint immediately revokes benign periodic service exemptions! */
    if (r->taint_mask != 0U) return 0;

    double pcr = compute_pcr((double)r->total_bytes_out, (double)r->total_bytes_in);

    /* 1. Verified Tier-0/1 NTP (systemd-timesyncd / chrony on UDP/123) */
    if (r->cap_class == HW_CAP_NTP_SYNC &&
        r->prov_tier <= HW_BEH_PROV_TIER1_SYSTEM_LOCAL &&
        l4_proto == HW_BEH_L4_UDP && r->dst_port == 123U) {
        return 1;
    }

    /* 2. WireGuard / Tailscale mesh keepalives (HW_CAP_VPN_TUNNEL) */
    if (r->cap_class == HW_CAP_VPN_TUNNEL &&
        r->prov_tier <= HW_BEH_PROV_TIER1_SYSTEM_LOCAL) {
        return 1;
    }

    /* 3. apt / fwupd distro updaters (HW_CAP_SYSTEM_UPDATER, non-exfil profile) */
    if (r->cap_class == HW_CAP_SYSTEM_UPDATER &&
        r->prov_tier == HW_BEH_PROV_TIER0_SIGNED_DISTRO &&
        pcr <= 0.35) {
        return 1;
    }

    /* 4. Verified browser WebSocket / chat / mail keepalives (small frames, zero taint) */
    if ((r->cap_class == HW_CAP_WEB_BROWSER || r->cap_class == HW_CAP_MAIL_CHAT) &&
        r->prov_tier <= HW_BEH_PROV_TIER1_SYSTEM_LOCAL &&
        mean_out <= 192.0 && mean_in <= 384.0 && pcr <= 0.35) {
        return 1;
    }

    /* 5. Media streaming (bytes_in >> bytes_out, strongly negative PCR, multi-KiB chunks) */
    if (r->prov_tier <= HW_BEH_PROV_TIER2_USER_TRUSTED &&
        (r->cap_class == HW_CAP_MEDIA_RTC ||
         r->cap_class == HW_CAP_WEB_BROWSER ||
         r->cap_class == HW_CAP_DEFAULT) &&
        pcr <= -0.50 && r->total_bytes_in >= 65536ULL && mean_in >= 4096.0) {
        return 1;
    }

    /* 6. Verified untainted bulk uploaders (git push, rsync, scp, borg/restic) */
    if (r->prov_tier <= HW_BEH_PROV_TIER1_SYSTEM_LOCAL &&
        ((r->cap_class == HW_CAP_BACKUP_UPLOAD && mean_out >= 16384.0 && pcr >= 0.50) ||
         (r->cap_class == HW_CAP_DEV_TOOL && mean_out >= 32768.0 && pcr >= 0.60))) {
        return 1;
    }

    /* 7. Verified untainted bidirectional WebRTC / RTC video conferencing over UDP */
    if (r->cap_class == HW_CAP_MEDIA_RTC &&
        r->prov_tier <= HW_BEH_PROV_TIER1_SYSTEM_LOCAL &&
        l4_proto == HW_BEH_L4_UDP &&
        mean_out >= 16384.0 && mean_in >= 16384.0 &&
        fabs(pcr) <= 0.45) {
        return 1;
    }

    return 0;
}

static void compute_disp_stats(const double *vals, int n, double *out_cv_eff, double *out_qcd, double *out_med) {
    if (n < 3) {
        *out_cv_eff = 9.99;
        *out_qcd = 1.0;
        *out_med = 0.0;
        return;
    }
    double sum = 0.0;
    double sorted[HW_BEH_RING_SAMPLES];
    for (int i = 0; i < n; i++) {
        sum += vals[i];
        sorted[i] = vals[i];
    }
    double mean = sum / (double)n;
    double vsum = 0.0;
    for (int i = 0; i < n; i++) {
        double d = vals[i] - mean;
        vsum += d * d;
    }
    double std = sqrt(vsum / (double)(n - 1));
    double cv = (mean > 1e-9) ? (std / mean) : 9.99;

    insertion_sort_d(sorted, n);
    double q1 = percentile_sorted(sorted, n, 0.25);
    double q2 = percentile_sorted(sorted, n, 0.50);
    double q3 = percentile_sorted(sorted, n, 0.75);
    double qcd = (q3 + q1 > 1e-9) ? ((q3 - q1) / (q3 + q1)) : 1.0;

    double cv_trim = cv;
    if (n >= 10) {
        int trim_k = n / 10;
        if (trim_k < 1) trim_k = 1;
        int nt = n - 2 * trim_k;
        if (nt >= 6) {
            double tsum = 0.0;
            for (int i = trim_k; i < n - trim_k; i++) tsum += sorted[i];
            double tmean = tsum / (double)nt;
            double tvar = 0.0;
            for (int i = trim_k; i < n - trim_k; i++) {
                double d = sorted[i] - tmean;
                tvar += d * d;
            }
            double tstd = sqrt(tvar / (double)(nt - 1));
            cv_trim = (tmean > 1e-9) ? (tstd / tmean) : cv;
        }
    }
    *out_cv_eff = (cv_trim * 1.12 < cv) ? (cv_trim * 1.12) : cv;
    *out_qcd = qcd;
    *out_med = q2;
}

static double compute_bartlett_pmr_series(const double *t_pts, int n_pts, double T_ref) {
    if (n_pts < 8 || T_ref <= 1e-6) return 1.0;
    double span = t_pts[n_pts - 1] - t_pts[0];
    if (span <= 1e-6) return 1.0;

    enum { K_FREQS = 32 };
    double p_full_s[K_FREQS];
    double p_bart_s[K_FREQS];

    double f0 = 1.0 / T_ref;
    double f_min = 0.35 * f0;
    double f_dc_guard = 1.35 / span;
    if (f_min < f_dc_guard) f_min = f_dc_guard;
    double f_max = 3.20 * f0;
    if (f_max <= f_min * 1.5) f_max = f_min * 4.0;
    double log_ratio = log(f_max / f_min);

    int W = 6;
    if (n_pts < W) W = n_pts;
    int n_wins = n_pts - W + 1;

    double max_full = 0.0;
    double max_bart = 0.0;

    for (int m = 0; m < K_FREQS; m++) {
        double frac = (double)m / (double)(K_FREQS - 1);
        double freq = f_min * exp(frac * log_ratio);
        double omega = HW_TWO_PI * freq;

        double cs[HW_BEH_RING_SAMPLES + 1];
        double sn[HW_BEH_RING_SAMPLES + 1];
        double c_tot = 0.0, s_tot = 0.0;
        double win_c = 0.0, win_s = 0.0;
        double bart_sum = 0.0;

        for (int i = 0; i < n_pts; i++) {
            double ang = omega * (t_pts[i] - t_pts[0]);
            double cv_i = cos(ang);
            double sv_i = sin(ang);
            cs[i] = cv_i;
            sn[i] = sv_i;
            c_tot += cv_i;
            s_tot += sv_i;

            win_c += cv_i;
            win_s += sv_i;
            if (i >= W) {
                win_c -= cs[i - W];
                win_s -= sn[i - W];
            }
            if (i >= W - 1) {
                bart_sum += (win_c * win_c + win_s * win_s) / (double)W;
            }
        }

        double pf = (c_tot * c_tot + s_tot * s_tot) / (double)n_pts;
        double pb = bart_sum / (double)n_wins;

        p_full_s[m] = pf;
        p_bart_s[m] = pb;
        if (pf > max_full) max_full = pf;
        if (pb > max_bart) max_bart = pb;
    }

    insertion_sort_d(p_full_s, K_FREQS);
    insertion_sort_d(p_bart_s, K_FREQS);
    double med_full = percentile_sorted(p_full_s, K_FREQS, 0.50);
    double med_bart = percentile_sorted(p_bart_s, K_FREQS, 0.50);

    double pmr_bart = (med_bart > 1e-6) ? (max_bart / med_bart) : 1.0;
    double pmr_full = (med_full > 1e-6) ? (max_full / med_full) : 1.0;
    double pmr_full_cal = (max_full >= 7.5) ? (pmr_full / 2.6) : 1.0;
    return (pmr_bart > pmr_full_cal) ? pmr_bart : pmr_full_cal;
}

static void evaluate_beacon_ring(hw_beh_engine_t *eng,
                                 hw_beacon_ring_t *r,
                                 uint8_t l4_proto,
                                 hw_beh_verdict_t *out) {
    uint32_t stored = (r->count < HW_BEH_RING_SAMPLES) ? r->count : HW_BEH_RING_SAMPLES;
    if (stored < 9U) {
        return;
    }

    /* Extract chronological IATs (seconds) and payload sizes */
    double dts[HW_BEH_RING_SAMPLES];
    double sorted_dt[HW_BEH_RING_SAMPLES];
    double outs[HW_BEH_RING_SAMPLES];
    double sorted_out[HW_BEH_RING_SAMPLES];
    int n_dt = 0;
    int n_out = 0;
    double sum_out = 0.0;
    double sum_in = 0.0;

    uint16_t start = (r->count < HW_BEH_RING_SAMPLES)
                         ? 0U
                         : (uint16_t)(r->head & (HW_BEH_RING_SAMPLES - 1U));

    for (uint32_t i = 0; i < stored; i++) {
        uint16_t idx = (uint16_t)((start + i) & (HW_BEH_RING_SAMPLES - 1U));
        uint32_t bo = r->bytes_out[idx];
        uint32_t bi = r->bytes_in[idx];
        sum_out += (double)bo;
        sum_in  += (double)bi;
        if (bo > 0) {
            outs[n_out] = (double)bo;
            sorted_out[n_out] = (double)bo;
            n_out++;
        }
        if ((r->sample_flags[idx] & 0x01U) && r->dt_ms[idx] > 0U) {
            double sec = (double)r->dt_ms[idx] * 1e-3;
            dts[n_dt] = sec;
            sorted_dt[n_dt] = sec;
            n_dt++;
        }
    }

    if (n_dt < 8) {
        return;
    }

    double mean_out = sum_out / (double)stored;
    double mean_in  = sum_in  / (double)stored;

    /* Check strict 0.0% FPR benign periodic service exemptions first */
    if (is_benign_periodic_exempt(r, l4_proto, mean_out, mean_in)) {
        r->sprt_llr *= 0.5;
        r->martingale = 1.0;
        r->last_pvalue = 1.0f;
        r->last_score = 0.0f;
        if (out) {
            out->flags |= HW_BEH_FLAG_BENIGN_EXEMPT;
            out->beacon_pvalue = 1.0f;
            out->beacon_martingale = 1.0f;
        }
        return;
    }

    eng->stats.beacon_evals_total++;
    r->eval_count++;

    /* 1. IAT Coefficient of Variation (CV) & Outlier-Resistant Trimmed CV */
    double dt_sum = 0.0;
    for (int i = 0; i < n_dt; i++) dt_sum += dts[i];
    double dt_mean = dt_sum / (double)n_dt;
    double var_sum = 0.0;
    for (int i = 0; i < n_dt; i++) {
        double d = dts[i] - dt_mean;
        var_sum += d * d;
    }
    double dt_std = sqrt(var_sum / (double)(n_dt - 1));
    double cv = (dt_mean > 1e-9) ? (dt_std / dt_mean) : 9.99;

    /* Sort for robust quartiles (QCD) and trimmed CV */
    insertion_sort_d(sorted_dt, n_dt);
    double q1 = percentile_sorted(sorted_dt, n_dt, 0.25);
    double q2 = percentile_sorted(sorted_dt, n_dt, 0.50);
    double q3 = percentile_sorted(sorted_dt, n_dt, 0.75);
    double qcd = (q3 + q1 > 1e-9) ? ((q3 - q1) / (q3 + q1)) : 1.0;

    double cv_trim = cv;
    if (n_dt >= 10) {
        int trim_k = n_dt / 10;
        if (trim_k < 1) trim_k = 1;
        int nt = n_dt - 2 * trim_k;
        if (nt >= 6) {
            double tsum = 0.0;
            for (int i = trim_k; i < n_dt - trim_k; i++) tsum += sorted_dt[i];
            double tmean = tsum / (double)nt;
            double tvar = 0.0;
            for (int i = trim_k; i < n_dt - trim_k; i++) {
                double d = sorted_dt[i] - tmean;
                tvar += d * d;
            }
            double tstd = sqrt(tvar / (double)(nt - 1));
            cv_trim = (tmean > 1e-9) ? (tstd / tmean) : cv;
        }
    }
    double cv_eff = (cv_trim * 1.12 < cv) ? (cv_trim * 1.12) : cv;

    /* 2. Payload-Size Consistency (CV & robust QCD of outbound payload sizes) */
    double size_cv = 1.0;
    if (n_out >= 4) {
        double osum = 0.0;
        for (int i = 0; i < n_out; i++) osum += outs[i];
        double omean = osum / (double)n_out;
        double ovar = 0.0;
        for (int i = 0; i < n_out; i++) {
            double d = outs[i] - omean;
            ovar += d * d;
        }
        double ostd = sqrt(ovar / (double)(n_out - 1));
        double raw_scv = (omean > 1e-9) ? (ostd / omean) : 0.0;
        insertion_sort_d(sorted_out, n_out);
        double oq1 = percentile_sorted(sorted_out, n_out, 0.25);
        double oq3 = percentile_sorted(sorted_out, n_out, 0.75);
        double oqcd = (oq3 + oq1 > 1e-9) ? ((oq3 - oq1) / (oq3 + oq1)) : 0.0;
        size_cv = (oqcd * 1.35 < raw_scv) ? (oqcd * 1.35) : raw_scv;
    }

    /* 3. Quantized Lag Autocorrelation (ACF) on kernel-smoothed impulse train */
    double t_series[HW_BEH_RING_SAMPLES + 1];
    t_series[0] = 0.0;
    for (int i = 0; i < n_dt; i++) {
        t_series[i + 1] = t_series[i] + dts[i];
    }
    int n_pts = n_dt + 1;
    double span = t_series[n_dt];
    double T_med = (q2 > 1e-6) ? q2 : dt_mean;

    double acf_peak = 0.0;
    double acf_ratio = 0.0;
    if (span > 1e-6 && T_med > 1e-6) {
        double bin_w = 0.05 * T_med;
        if (span / 248.0 > bin_w) bin_w = span / 248.0;
        int M = (int)floor(span / bin_w) + 5;
        if (M < 16) M = 16;
        if (M > 256) M = 256;

        double bins[256];
        memset(bins, 0, sizeof(bins));
        int radius = (int)llround(0.12 * T_med / bin_w);
        if (radius < 1) radius = 1;
        if (radius > 3) radius = 3;

        for (int i = 0; i < n_pts; i++) {
            int cbin = (int)llround(t_series[i] / bin_w);
            for (int dr = -radius; dr <= radius; dr++) {
                int bidx = cbin + dr;
                if (bidx >= 0 && bidx < M) {
                    double w = 1.0 - (double)abs(dr) / (double)(radius + 1);
                    bins[bidx] += w;
                }
            }
        }

        double bmean = 0.0;
        for (int u = 0; u < M; u++) bmean += bins[u];
        bmean /= (double)M;
        double e0 = 0.0;
        for (int u = 0; u < M; u++) {
            bins[u] -= bmean;
            e0 += bins[u] * bins[u];
        }

        if (e0 > 1e-12) {
            int tau0 = (int)llround(T_med / bin_w);
            if (tau0 < 3) tau0 = 3;
            int max_lag = (int)llround(2.4 * (double)tau0);
            if (max_lag > M - 4) max_lag = M - 4;
            if (max_lag < 4) max_lag = 4;

            double r_abs[256];
            int n_lags = 0;
            int lo_band = (int)floor(0.55 * (double)tau0);
            int hi_band = (int)ceil(1.45 * (double)tau0);
            if (lo_band < 2) lo_band = 2;
            if (hi_band > max_lag) hi_band = max_lag;

            for (int tau = 1; tau <= max_lag; tau++) {
                double acc = 0.0;
                int limit = M - tau;
                for (int u = 0; u < limit; u++) {
                    acc += bins[u] * bins[u + tau];
                }
                double r_tau = acc / e0;
                r_abs[n_lags++] = fabs(r_tau);
                if (tau >= lo_band && tau <= hi_band && r_tau > acf_peak) {
                    acf_peak = r_tau;
                }
            }

            if (n_lags > 2) {
                insertion_sort_d(r_abs, n_lags);
                double med_r = percentile_sorted(r_abs, n_lags, 0.50);
                if (acf_peak > 0.0) {
                    acf_ratio = acf_peak / (med_r > 0.03 ? med_r : 0.03);
                }
            }
        }
    }

    /* 4. Harmonic / Lomb-Scargle + Bartlett Periodogram Peak-to-Median Ratio (PMR) */
    double pmr_eff = 1.0;
    if (span > 1e-6 && T_med > 1e-6) {
        enum { K_FREQS = 48 };
        double p_full_s[K_FREQS];
        double p_bart_s[K_FREQS];

        double f0 = 1.0 / T_med;
        double f_min = 0.35 * f0;
        double f_dc_guard = 1.35 / span;
        if (f_min < f_dc_guard) f_min = f_dc_guard;
        double f_max = 3.20 * f0;
        if (f_max <= f_min * 1.5) f_max = f_min * 4.0;
        double log_ratio = log(f_max / f_min);

        int W = 6;
        if (n_pts < W) W = n_pts;
        int n_wins = n_pts - W + 1;

        double max_full = 0.0;
        double max_bart = 0.0;

        for (int m = 0; m < K_FREQS; m++) {
            double frac = (double)m / (double)(K_FREQS - 1);
            double freq = f_min * exp(frac * log_ratio);
            double omega = HW_TWO_PI * freq;

            double cs[HW_BEH_RING_SAMPLES + 1];
            double sn[HW_BEH_RING_SAMPLES + 1];
            double c_tot = 0.0, s_tot = 0.0;
            double win_c = 0.0, win_s = 0.0;
            double bart_sum = 0.0;

            for (int i = 0; i < n_pts; i++) {
                double ang = omega * t_series[i];
                double cv_i = cos(ang);
                double sv_i = sin(ang);
                cs[i] = cv_i;
                sn[i] = sv_i;
                c_tot += cv_i;
                s_tot += sv_i;

                win_c += cv_i;
                win_s += sv_i;
                if (i >= W) {
                    win_c -= cs[i - W];
                    win_s -= sn[i - W];
                }
                if (i >= W - 1) {
                    bart_sum += (win_c * win_c + win_s * win_s) / (double)W;
                }
            }

            double pf = (c_tot * c_tot + s_tot * s_tot) / (double)n_pts;
            double pb = bart_sum / (double)n_wins;

            p_full_s[m] = pf;
            p_bart_s[m] = pb;
            if (pf > max_full) max_full = pf;
            if (pb > max_bart) max_bart = pb;
        }

        insertion_sort_d(p_full_s, K_FREQS);
        insertion_sort_d(p_bart_s, K_FREQS);
        double med_full = percentile_sorted(p_full_s, K_FREQS, 0.50);
        double med_bart = percentile_sorted(p_bart_s, K_FREQS, 0.50);

        double pmr_bart = (med_bart > 1e-6) ? (max_bart / med_bart) : 1.0;
        double pmr_full = (med_full > 1e-6) ? (max_full / med_full) : 1.0;

        /* Normalize full-series PMR by its higher Exp(1) null peak factor (~3x) */
        double pmr_full_cal = (max_full >= 7.5) ? (pmr_full / 2.6) : 1.0;
        pmr_eff = (pmr_bart > pmr_full_cal) ? pmr_bart : pmr_full_cal;
    }

    /* 4B. Multi-Mode (Bimodal T_a, T_b) & Chaff-Coalesced Periodicity Recovery
     * Defeats alternating sleep periods (T, kT) and short chaff bursts that inflate
     * single-mode CV/QCD while preserving 0.0% FPR on memoryless Poisson/Pareto traffic. */
    if ((cv_eff >= 0.42 || qcd >= 0.35) && n_dt >= 12) {
        /* (a) Bimodal alternating super-period check: consecutive 2-step sums + even/odd halves */
        double pair_dt[HW_BEH_RING_SAMPLES];
        double even_dt[HW_BEH_RING_SAMPLES];
        double odd_dt[HW_BEH_RING_SAMPLES];
        int n_pair = n_dt - 1;
        int n_even = 0, n_odd = 0;
        for (int i = 0; i < n_pair; i++) {
            pair_dt[i] = dts[i] + dts[i + 1];
        }
        for (int i = 0; i < n_dt; i++) {
            if ((i & 1) == 0) even_dt[n_even++] = dts[i];
            else              odd_dt[n_odd++]   = dts[i];
        }
        if (n_pair >= 11 && n_even >= 6 && n_odd >= 6) {
            double p_cv = 9.99, p_qcd = 1.0, p_med = 0.0;
            double e_cv = 9.99, e_qcd = 1.0, e_med = 0.0;
            double o_cv = 9.99, o_qcd = 1.0, o_med = 0.0;
            compute_disp_stats(pair_dt, n_pair, &p_cv, &p_qcd, &p_med);
            compute_disp_stats(even_dt, n_even, &e_cv, &e_qcd, &e_med);
            compute_disp_stats(odd_dt,  n_odd,  &o_cv, &o_qcd, &o_med);
            double sub_cv  = (e_cv > o_cv) ? e_cv : o_cv;
            double sub_qcd = (e_qcd > o_qcd) ? e_qcd : o_qcd;
            if (p_cv < 0.28 && p_qcd < 0.22 && sub_cv < 0.35 && sub_qcd < 0.28 && p_med > 1e-6) {
                double t_super[HW_BEH_RING_SAMPLES + 1];
                int n_sup = 0;
                for (int i = 0; i < n_pts; i += 2) {
                    t_super[n_sup++] = t_series[i];
                }
                double sp_pmr = compute_bartlett_pmr_series(t_super, n_sup, p_med);
                if (sp_pmr >= 2.6 || (p_cv < 0.20 && p_qcd < 0.16)) {
                    if (p_cv < cv_eff) cv_eff = p_cv;
                    if (p_qcd < qcd)   qcd = p_qcd;
                    if (sp_pmr > pmr_eff) pmr_eff = sp_pmr;
                }
            }
        }

        /* (b) Chaff-coalesced dominant-mode periodicity check: merge short intra-burst chaff
         * arrivals (< 0.25 * Q3) and evaluate the surviving primary arrival train. */
        if ((cv_eff >= 0.42 || qcd >= 0.35) && n_dt >= 14 && q3 > 1e-6) {
            double chaff_thr = 0.25 * q3;
            double coal_t[HW_BEH_RING_SAMPLES + 1];
            double coal_dt[HW_BEH_RING_SAMPLES];
            int n_coal_pts = 0;
            int n_coal_dt = 0;
            coal_t[n_coal_pts++] = t_series[0];
            double t_anchor = t_series[0];
            for (int i = 1; i < n_pts; i++) {
                double gap = t_series[i] - t_anchor;
                if (gap >= chaff_thr) {
                    coal_dt[n_coal_dt++] = gap;
                    coal_t[n_coal_pts++] = t_series[i];
                    t_anchor = t_series[i];
                }
            }
            if (n_coal_dt >= 10 &&
                (n_dt - n_coal_dt) >= 2 &&
                (double)n_coal_dt >= 0.48 * (double)n_dt) {
                double c_cv = 9.99, c_qcd = 1.0, c_med = 0.0;
                compute_disp_stats(coal_dt, n_coal_dt, &c_cv, &c_qcd, &c_med);
                if (c_cv < 0.26 && c_qcd < 0.20 && c_med > 1e-6) {
                    double c_pmr = compute_bartlett_pmr_series(coal_t, n_coal_pts, c_med);
                    if (c_pmr >= 2.8) {
                        if (c_cv < cv_eff) cv_eff = c_cv;
                        if (c_qcd < qcd)   qcd = c_qcd;
                        if (c_pmr > pmr_eff) pmr_eff = c_pmr;
                    }
                }
            }
        }
    }

    /* 5. Composite Nonconformity Score, Conformal p-Value, Decayed SPRT & Vovk Martingale */
    double timing_score = 0.0;
    if (cv_eff < 0.48 && qcd < 0.38) {
        double s_cv  = (0.48 - cv_eff) / 0.48; /* 0..1 */
        double s_qcd = (0.38 - qcd) / 0.38;    /* 0..1 */
        timing_score = 48.0 * (0.55 * s_cv + 0.45 * s_qcd);
        if (cv_eff < 0.36 && qcd < 0.30) {
            timing_score += 12.0;
        }
    }

    double spectral_score = 0.0;
    if (pmr_eff >= 2.6) {
        double p_excess = (pmr_eff - 2.6) / 4.0;
        if (p_excess > 1.0) p_excess = 1.0;
        spectral_score += 18.0 * p_excess;
    }
    if (acf_peak >= 0.22 && acf_ratio >= 2.0) {
        double a_excess = (acf_peak - 0.22) / 0.45;
        if (a_excess > 1.0) a_excess = 1.0;
        spectral_score += 14.0 * a_excess;
    }

    double size_score = 0.0;
    if (size_cv < 0.28) {
        size_score = 14.0 * ((0.28 - size_cv) / 0.28);
    }

    double prov_bonus = 0.0;
    if (r->taint_mask != 0U) {
        prov_bonus += 14.0;
    }
    if (r->prov_tier >= HW_BEH_PROV_TIER3_UNTRUSTED ||
        r->cap_class == HW_CAP_UNTRUSTED ||
        r->cap_class == HW_CAP_OFFLINE_APP) {
        prov_bonus += 10.0;
    } else if (r->cap_class == HW_CAP_SCRIPT_CLI ||
               r->cap_class == HW_CAP_CONTAINER) {
        prov_bonus += 5.0;
    }

    /* Require genuine timing periodicity before adding size/provenance bonuses */
    double raw_score = 0.0;
    if (timing_score > 8.0) {
        raw_score = timing_score + spectral_score + size_score + prov_bonus;
        if (raw_score > 100.0) raw_score = 100.0;
    }

    /* Analytical conformal p-value against Poisson/organic null distribution */
    double p_val = 0.75;
    if (raw_score >= 70.0) {
        p_val = 0.002;
    } else if (raw_score >= 52.0) {
        p_val = 0.006;
    } else if (raw_score >= 38.0) {
        p_val = 0.018;
    } else if (raw_score >= 25.0) {
        p_val = 0.080;
    } else if (cv_eff > 0.65 && qcd > 0.45) {
        p_val = 0.85;
    }

    /* Exponentially decayed Wald SPRT (gamma = 0.92, Page reflecting barrier at 0) */
    double delta_llr = -2.2;
    if (timing_score >= 16.0 && (spectral_score >= 5.0 || (cv_eff < 0.36 && qcd < 0.30))) {
        delta_llr = 1.6 + 0.065 * raw_score;
    } else if (timing_score >= 10.0 && spectral_score >= 8.0) {
        delta_llr = 1.0 + 0.04 * raw_score;
    } else if (cv_eff > 0.65 || qcd > 0.45) {
        delta_llr = -3.0;
    }

    r->sprt_llr = 0.92 * r->sprt_llr + delta_llr;
    if (r->sprt_llr < 0.0)  r->sprt_llr = 0.0;
    if (r->sprt_llr > 50.0) r->sprt_llr = 50.0;

    /* Vovk Conformal Power Martingale (epsilon = 0.80, reflecting floor 1.0) */
    const double eps = 0.80;
    double bet = eps * pow(p_val, eps - 1.0);
    r->martingale *= bet;
    if (r->martingale < 1.0) r->martingale = 1.0;
    if (r->martingale > 1e9) r->martingale = 1e9;

    r->last_cv      = (float)cv_eff;
    r->last_qcd     = (float)qcd;
    r->last_acf     = (float)acf_ratio;
    r->last_pmr     = (float)pmr_eff;
    r->last_size_cv = (float)size_cv;
    r->last_pvalue  = (float)p_val;
    r->last_score   = (float)raw_score;

    /* Decision fusion */
    uint8_t act = HW_BEH_ACT_PASS;
    uint16_t reason = HW_BEH_REASON_OK;

    int is_periodic_confirmed =
        (cv_eff < 0.42 && qcd < 0.35 &&
         (pmr_eff >= 2.5 || acf_peak >= 0.22 || (cv_eff < 0.34 && qcd < 0.28)));

    if (is_periodic_confirmed && (r->sprt_llr >= 11.5 || r->martingale >= 25.0 ||
                                  (raw_score >= 68.0 && n_dt >= 14))) {
        act = HW_BEH_ACT_BLOCK;
        if (r->is_aggregate && r->distinct_dsts >= 2U) {
            reason = HW_BEH_REASON_BEACON_MULTI_DST;
        } else if (r->martingale >= 25.0 && r->sprt_llr < 11.5) {
            reason = HW_BEH_REASON_BEACON_MARTINGALE;
        } else {
            reason = HW_BEH_REASON_BEACON_PERIODIC;
        }
        eng->stats.beacon_blocks++;
        r->flags |= HW_RING_FLAG_BEACON_BLOCKED;
    } else if (is_periodic_confirmed && (r->sprt_llr >= 5.5 || r->martingale >= 8.0 ||
                                         (raw_score >= 50.0 && n_dt >= 11))) {
        act = HW_BEH_ACT_ALERT;
        reason = (r->is_aggregate && r->distinct_dsts >= 2U)
                     ? HW_BEH_REASON_BEACON_MULTI_DST
                     : HW_BEH_REASON_BEACON_PERIODIC;
        eng->stats.beacon_alerts++;
        r->flags |= HW_RING_FLAG_BEACON_ALERTED;
    }

    if (out) {
        out->flags |= HW_BEH_FLAG_SPECTRAL_EVALUATED;
        out->flags |= r->is_aggregate ? HW_BEH_FLAG_AGGREGATE_RING : HW_BEH_FLAG_PAIR_RING;
        if (act > out->action || out->beacon_score < r->last_score) {
            out->beacon_cv         = r->last_cv;
            out->beacon_qcd        = r->last_qcd;
            out->beacon_acf        = r->last_acf;
            out->beacon_pmr        = r->last_pmr;
            out->beacon_size_cv    = r->last_size_cv;
            out->beacon_sprt_llr   = (float)r->sprt_llr;
            out->beacon_martingale = (float)r->martingale;
            out->beacon_pvalue     = r->last_pvalue;
            out->beacon_score      = r->last_score;
        }
        if (act > out->action) {
            out->action = act;
            out->reason = reason;
        }
    }
}

/* =========================================================================
 * Module 2: Multi-Timescale Asymmetric Egress & Covert Exfiltration (H7)
 * ========================================================================= */

static void evaluate_lineage_exfil(hw_beh_engine_t *eng,
                                   hw_lineage_state_t *st,
                                   const hw_beh_flow_evt_t *evt,
                                   hw_beh_verdict_t *out) {
    double pcr1  = compute_pcr(st->win_out_bytes[0], st->win_in_bytes[0]);
    double pcr15 = compute_pcr(st->win_out_bytes[1], st->win_in_bytes[1]);
    double pcr6h = compute_pcr(st->win_out_bytes[2], st->win_in_bytes[2]);

    if (out) {
        out->pcr_1m       = (float)pcr1;
        out->pcr_15m      = (float)pcr15;
        out->pcr_6h       = (float)pcr6h;
        out->out_bytes_1m = (uint64_t)st->win_out_bytes[0];
        out->out_bytes_15m= (uint64_t)st->win_out_bytes[1];
        out->out_bytes_6h = (uint64_t)st->win_out_bytes[2];
    }

    uint8_t act = HW_BEH_ACT_PASS;
    uint16_t reason = HW_BEH_REASON_OK;

    /* 2A. Oversized Asymmetric ICMP Echo Covert Payload Transfers */
    if (evt && (evt->l4_proto == HW_BEH_L4_ICMP || evt->l4_proto == HW_BEH_L4_ICMPV6)) {
        float ent = (isfinite(evt->payload_entropy) &&
                     evt->payload_entropy >= 0.0f &&
                     evt->payload_entropy <= 8.0f)
                        ? evt->payload_entropy
                        : 0.0f;
        if (evt->bytes_out > 96U) {
            st->icmp_oversize_cnt++;
            if (ent >= 5.0f) {
                st->icmp_high_ent_cnt++;
            }
            if ((evt->flags & HW_EVT_FLAG_ICMP_ASYM_PAYLOAD) ||
                (uint64_t)evt->bytes_out > (uint64_t)evt->bytes_in + 32ULL) {
                st->icmp_asym_cnt++;
            }
        }
        if ((st->icmp_oversize_cnt >= 3U && st->icmp_high_ent_cnt >= 2U) ||
            (st->icmp_oversize_cnt >= 4U && st->icmp_asym_cnt >= 3U) ||
            (evt->bytes_out > 256U && ent >= 5.5f && st->icmp_oversize_cnt >= 2U)) {
            act = HW_BEH_ACT_BLOCK;
            reason = HW_BEH_REASON_ICMP_COVERT_EXFIL;
            eng->stats.icmp_covert_blocks++;
            if (out) out->flags |= HW_BEH_FLAG_ICMP_ASYM;
        }
    }

    /* 2B. Sustained Outbound-Heavy QUIC Datagram Padding (non-media, non-VPN) */
    float qpad = (evt && isfinite(evt->quic_pad_ratio) &&
                  evt->quic_pad_ratio >= 0.0f &&
                  evt->quic_pad_ratio <= 1.0f)
                     ? evt->quic_pad_ratio
                     : 0.0f;
    if (evt && ((evt->flags & HW_EVT_FLAG_QUIC_PADDING) || qpad >= 0.35f)) {
        int quic_exempt = (st->taint_mask == 0U &&
                           (st->cap_class == HW_CAP_VPN_TUNNEL ||
                            st->cap_class == HW_CAP_MEDIA_RTC) &&
                           st->prov_tier <= HW_BEH_PROV_TIER2_USER_TRUSTED);
        if (!quic_exempt) {
            st->quic_pad_pkts++;
            st->quic_pad_bytes_out += evt->bytes_out;
            st->quic_pad_bytes_in  += evt->bytes_in;
            double qpcr = compute_pcr((double)st->quic_pad_bytes_out,
                                      (double)st->quic_pad_bytes_in);
            if (st->quic_pad_pkts >= 6U && qpcr >= 0.65 && st->quic_pad_bytes_out >= 16384ULL) {
                act = HW_BEH_ACT_BLOCK;
                reason = HW_BEH_REASON_QUIC_COVERT_EXFIL;
                eng->stats.quic_covert_blocks++;
                if (out) out->flags |= HW_BEH_FLAG_QUIC_PADDING;
            }
        } else if (out) {
            out->flags |= HW_BEH_FLAG_BENIGN_EXEMPT;
        }
    }

    /* 2C. Multi-Timescale Sustained High-PCR (>= 0.80) Asymmetric Egress */
    if (act < HW_BEH_ACT_BLOCK) {
        /* 0.0% FPR exemptions for legitimate uploaders / media / VPN when untainted */
        int upload_exempt = (st->taint_mask == 0U &&
                             st->prov_tier <= HW_BEH_PROV_TIER2_USER_TRUSTED &&
                             (st->cap_class == HW_CAP_DEV_TOOL ||
                              st->cap_class == HW_CAP_BACKUP_UPLOAD ||
                              st->cap_class == HW_CAP_MEDIA_RTC ||
                              st->cap_class == HW_CAP_VPN_TUNNEL));

        if (upload_exempt) {
            if (out) out->flags |= HW_BEH_FLAG_BENIGN_EXEMPT;
        } else {
            double thr_1m_alert, thr_1m_block;
            double thr_15m_alert, thr_15m_block;
            double thr_6h_alert, thr_6h_block;

            if (st->taint_mask != 0U ||
                st->prov_tier >= HW_BEH_PROV_TIER3_UNTRUSTED ||
                st->cap_class == HW_CAP_UNTRUSTED ||
                st->cap_class == HW_CAP_OFFLINE_APP) {
                thr_1m_alert  = 256.0 * 1024.0;
                thr_1m_block  = 1024.0 * 1024.0;
                thr_15m_alert = 512.0 * 1024.0;
                thr_15m_block = 2.0 * 1024.0 * 1024.0;
                thr_6h_alert  = 1024.0 * 1024.0;
                thr_6h_block  = 4.0 * 1024.0 * 1024.0;
            } else if (st->cap_class == HW_CAP_WEB_BROWSER) {
                /* Untainted browser: normal downloads have PCR < 0; allow normal uploads */
                thr_1m_alert  = 16.0 * 1024.0 * 1024.0;
                thr_1m_block  = 64.0 * 1024.0 * 1024.0;
                thr_15m_alert = 32.0 * 1024.0 * 1024.0;
                thr_15m_block = 128.0 * 1024.0 * 1024.0;
                thr_6h_alert  = 64.0 * 1024.0 * 1024.0;
                thr_6h_block  = 256.0 * 1024.0 * 1024.0;
            } else {
                /* Non-uploader CLI / script / server-daemon / container / updater */
                thr_1m_alert  = 1024.0 * 1024.0;
                thr_1m_block  = 4.0 * 1024.0 * 1024.0;
                thr_15m_alert = 2.0 * 1024.0 * 1024.0;
                thr_15m_block = 4.0 * 1024.0 * 1024.0;
                thr_6h_alert  = 4.0 * 1024.0 * 1024.0;
                thr_6h_block  = 8.0 * 1024.0 * 1024.0;
            }

            /* Diluted-PCR tier (0.55 <= PCR < 0.80): catches slow egress padded with
             * ~15-28% dummy inbound bytes to stay below the 0.80 cliff */
            double dil_1m_alert, dil_1m_block;
            double dil_15m_alert, dil_15m_block;
            double dil_6h_alert, dil_6h_block;

            if (st->taint_mask != 0U ||
                st->prov_tier >= HW_BEH_PROV_TIER3_UNTRUSTED ||
                st->cap_class == HW_CAP_UNTRUSTED ||
                st->cap_class == HW_CAP_OFFLINE_APP) {
                dil_1m_alert  = 1.0 * 1024.0 * 1024.0;
                dil_1m_block  = 2.0 * 1024.0 * 1024.0;
                dil_15m_alert = 2.0 * 1024.0 * 1024.0;
                dil_15m_block = 4.0 * 1024.0 * 1024.0;
                dil_6h_alert  = 3.0 * 1024.0 * 1024.0;
                dil_6h_block  = 6.0 * 1024.0 * 1024.0;
            } else if (st->cap_class == HW_CAP_WEB_BROWSER) {
                dil_1m_alert  = 32.0 * 1024.0 * 1024.0;
                dil_1m_block  = 96.0 * 1024.0 * 1024.0;
                dil_15m_alert = 64.0 * 1024.0 * 1024.0;
                dil_15m_block = 192.0 * 1024.0 * 1024.0;
                dil_6h_alert  = 128.0 * 1024.0 * 1024.0;
                dil_6h_block  = 384.0 * 1024.0 * 1024.0;
            } else {
                dil_1m_alert  = 2.0 * 1024.0 * 1024.0;
                dil_1m_block  = 5.0 * 1024.0 * 1024.0;
                dil_15m_alert = 4.0 * 1024.0 * 1024.0;
                dil_15m_block = 7.0 * 1024.0 * 1024.0;
                dil_6h_alert  = 6.0 * 1024.0 * 1024.0;
                dil_6h_block  = 10.0 * 1024.0 * 1024.0;
            }

            int slow_block = (pcr6h >= 0.80 && st->win_out_bytes[2] >= thr_6h_block) ||
                             (pcr15 >= 0.80 && st->win_out_bytes[1] >= thr_15m_block) ||
                             (pcr6h >= 0.55 && st->win_out_bytes[2] >= dil_6h_block) ||
                             (pcr15 >= 0.55 && st->win_out_bytes[1] >= dil_15m_block);
            int fast_block = (pcr1 >= 0.80 && st->win_out_bytes[0] >= thr_1m_block) ||
                             (pcr1 >= 0.55 && st->win_out_bytes[0] >= dil_1m_block);
            int slow_alert = (pcr6h >= 0.80 && st->win_out_bytes[2] >= thr_6h_alert) ||
                             (pcr15 >= 0.80 && st->win_out_bytes[1] >= thr_15m_alert) ||
                             (pcr6h >= 0.55 && st->win_out_bytes[2] >= dil_6h_alert) ||
                             (pcr15 >= 0.55 && st->win_out_bytes[1] >= dil_15m_alert);
            int fast_alert = (pcr1 >= 0.80 && st->win_out_bytes[0] >= thr_1m_alert) ||
                             (pcr1 >= 0.55 && st->win_out_bytes[0] >= dil_1m_alert);

            if (slow_block || fast_block) {
                act = HW_BEH_ACT_BLOCK;
                reason = slow_block ? HW_BEH_REASON_EXFIL_SLOW_AND_LOW
                                    : HW_BEH_REASON_EXFIL_HIGH_PCR;
                eng->stats.exfil_blocks++;
                if (out) out->flags |= HW_BEH_FLAG_PCR_TRIGGER;
            } else if (slow_alert || fast_alert) {
                act = HW_BEH_ACT_ALERT;
                reason = slow_alert ? HW_BEH_REASON_EXFIL_SLOW_AND_LOW
                                    : HW_BEH_REASON_EXFIL_HIGH_PCR;
                eng->stats.exfil_alerts++;
                if (out) out->flags |= HW_BEH_FLAG_PCR_TRIGGER;
            }
        }
    }

    if (out && act > out->action) {
        out->action = act;
        out->reason = reason;
    }
}

/* =========================================================================
 * Module 4 Helper: Cloud Metadata Gate & East-West Port Classifiers
 * ========================================================================= */

static inline int is_ctrl_plane_port(uint16_t port) {
    return (port == 2375U || port == 2376U || port == 6443U || port == 10250U);
}

static inline int is_admin_lateral_port(uint16_t port) {
    return (port == 22U   || port == 445U  || port == 3389U ||
            port == 5985U || port == 5986U || port == 389U  || port == 636U);
}

static inline int is_benign_lan_discovery_port(uint16_t port) {
    return (port == 5353U || port == 631U);
}

static int check_cloud_metadata_gate(hw_beh_engine_t *eng,
                                     uint8_t scope,
                                     uint8_t cap_class,
                                     uint8_t prov_tier,
                                     uint32_t taint_mask,
                                     uint8_t was_mapped,
                                     hw_beh_verdict_t *out) {
    if (scope != HW_SCOPE_CLOUD_METADATA) return 0;

    if (out) {
        out->scope = scope;
        if (was_mapped) out->flags |= HW_BEH_FLAG_IPV4_MAPPED;
    }

    /* Strictly untainted verified Tier-0 HW_CAP_CLOUD_AGENT only! */
    if (cap_class == HW_CAP_CLOUD_AGENT &&
        prov_tier == HW_BEH_PROV_TIER0_SIGNED_DISTRO &&
        taint_mask == 0U) {
        if (out) out->flags |= HW_BEH_FLAG_BENIGN_EXEMPT;
        return 0;
    }

    eng->stats.metadata_blocks++;
    if (out) {
        out->action = HW_BEH_ACT_BLOCK;
        out->reason = HW_BEH_REASON_CLOUD_METADATA_DENIED;
    }
    return 1;
}

/* =========================================================================
 * Public API Implementation
 * ========================================================================= */

hw_beh_engine_t *hw_beh_create(uint32_t cfg_flags, uint64_t seed_k0, uint64_t seed_k1) {
    hw_beh_engine_t *eng = (hw_beh_engine_t *)calloc(1, sizeof(hw_beh_engine_t));
    if (!eng) return NULL;
    eng->cfg_flags = (cfg_flags == 0U) ? HW_BEH_CFG_DEFAULT : cfg_flags;
    eng->k0 = (seed_k0 == 0ULL && seed_k1 == 0ULL) ? 0x243f6a8885a308d3ULL : seed_k0;
    eng->k1 = (seed_k0 == 0ULL && seed_k1 == 0ULL) ? 0x13198a2e03707344ULL : seed_k1;
    eng->stats.slab_bytes = sizeof(hw_beh_engine_t);
    eng->stats.beacon_ring_bytes = sizeof(hw_beacon_ring_t);
    return eng;
}

void hw_beh_destroy(hw_beh_engine_t *eng) {
    free(eng);
}

void hw_beh_reset(hw_beh_engine_t *eng) {
    if (!eng) return;
    uint32_t cfg = eng->cfg_flags;
    uint64_t k0 = eng->k0;
    uint64_t k1 = eng->k1;
    memset(eng, 0, sizeof(*eng));
    eng->cfg_flags = cfg;
    eng->k0 = k0;
    eng->k1 = k1;
    eng->stats.slab_bytes = sizeof(hw_beh_engine_t);
    eng->stats.beacon_ring_bytes = sizeof(hw_beacon_ring_t);
}

size_t hw_beh_slab_size(void) {
    return sizeof(hw_beh_engine_t);
}

size_t hw_beh_beacon_ring_size(void) {
    return sizeof(hw_beacon_ring_t);
}

void hw_beh_get_stats(const hw_beh_engine_t *eng, hw_beh_stats_t *out) {
    if (!eng || !out) return;
    *out = eng->stats;
}

/* -------------------------------------------------------------------------
 * Flow Telemetry Event (Modules 1, 2 & Metadata Gate)
 * ------------------------------------------------------------------------- */

int hw_beh_on_flow_event(hw_beh_engine_t *eng,
                         const hw_beh_flow_evt_t *evt,
                         hw_beh_verdict_t *out) {
    if (!eng || !evt) return -1;
    if (out) {
        memset(out, 0, sizeof(*out));
        out->beacon_pvalue = 1.0f;
        out->beacon_martingale = 1.0f;
    }

    eng->stats.flow_events_total++;

    uint8_t cfam = HW_BEH_AF_INET;
    uint8_t cip[16];
    uint8_t was_mapped = 0;
    canonicalize_ip(evt->family, evt->dst_ip, &cfam, cip, &was_mapped);
    uint8_t scope = classify_canonical_ip(cfam, cip);

    if (out) {
        out->scope = scope;
        if (was_mapped) out->flags |= HW_BEH_FLAG_IPV4_MAPPED;
    }

    /* Update per-lineage aggregate volume/covert state & sticky taint BEFORE gates */
    hw_lineage_state_t *lst = lookup_or_alloc_lineage(eng, evt->lineage_id, evt->now_ns, 1);
    uint32_t eff_taint = evt->taint_mask;
    if (lst) {
        lst->last_seen_ns = evt->now_ns;
        lst->cap_class = evt->cap_class;
        lst->prov_tier = evt->prov_tier;
        lst->taint_mask |= evt->taint_mask;
        eff_taint = lst->taint_mask;
    }

    /* Enforce Cloud Metadata Gate (with sticky lineage taint) even on flow telemetry path */
    if ((eng->cfg_flags & HW_BEH_CFG_ENABLE_TOPOLOGY) &&
        check_cloud_metadata_gate(eng, scope, evt->cap_class, evt->prov_tier,
                                  eff_taint, was_mapped, out)) {
        return 0;
    }

    uint64_t dst_key = (evt->dst_key != 0ULL)
                           ? evt->dst_key
                           : hash_dst_key(eng->k0, eng->k1, cfam, cip, evt->dst_port);

    if (lst) {

        /* Track distinct destination keys seen by this lineage */
        int found_dst = 0;
        uint32_t lim = (lst->distinct_dst_count < HW_DST_TRACK_SLOTS)
                           ? lst->distinct_dst_count
                           : HW_DST_TRACK_SLOTS;
        for (uint32_t i = 0; i < lim; i++) {
            if (lst->recent_dst_keys[i] == dst_key) {
                found_dst = 1;
                break;
            }
        }
        if (!found_dst) {
            lst->recent_dst_keys[lst->dst_cursor & (HW_DST_TRACK_SLOTS - 1U)] = dst_key;
            lst->dst_cursor++;
            lst->distinct_dst_count++;
        }

        /* Decay & accumulate 1m / 15m / 6h byte & packet windows */
        decay_lineage_windows(lst, evt->now_ns);
        uint32_t po = (evt->pkts_out > 0U) ? evt->pkts_out : (evt->bytes_out > 0U ? 1U : 0U);
        uint32_t pi = (evt->pkts_in > 0U)  ? evt->pkts_in  : (evt->bytes_in > 0U ? 1U : 0U);
        for (int w = 0; w < 3; w++) {
            lst->win_out_bytes[w] += (double)evt->bytes_out;
            lst->win_in_bytes[w]  += (double)evt->bytes_in;
            lst->win_out_pkts[w]  += (double)po;
            lst->win_in_pkts[w]   += (double)pi;
        }
    }

    /* Module 1: Update BOTH (lineage, dst_key) AND per-lineage aggregate beacon rings */
    if (eng->cfg_flags & HW_BEH_CFG_ENABLE_BEACON) {
        hw_beacon_ring_t *pair_r = lookup_or_alloc_pair_ring(eng, evt->lineage_id, dst_key,
                                                             evt->now_ns, 1);
        hw_beacon_ring_t *agg_r  = lookup_or_alloc_agg_ring(eng, evt->lineage_id,
                                                            evt->now_ns, 1);
        if (pair_r) {
            record_ring_sample(pair_r, evt->now_ns, evt->bytes_out, evt->bytes_in,
                               evt->dst_port, evt->cap_class, evt->prov_tier,
                               evt->taint_mask, evt->flags);
        }
        if (agg_r) {
            if (lst) agg_r->distinct_dsts = lst->distinct_dst_count;
            record_ring_sample(agg_r, evt->now_ns, evt->bytes_out, evt->bytes_in,
                               evt->dst_port, evt->cap_class, evt->prov_tier,
                               evt->taint_mask, evt->flags);
        }

        if (!(evt->flags & HW_EVT_FLAG_DEFER_SPECTRAL)) {
            int force = (evt->flags & HW_EVT_FLAG_FORCE_EVAL) != 0U;
            if (pair_r && (force || (pair_r->count >= 12U && (pair_r->count & 3U) == 0U))) {
                evaluate_beacon_ring(eng, pair_r, evt->l4_proto, out);
            }
            /* Evaluate aggregate ring when multiple destinations or aggregate cadence */
            if (agg_r && agg_r->distinct_dsts >= 2U &&
                (force || (agg_r->count >= 12U && (agg_r->count & 3U) == 0U))) {
                evaluate_beacon_ring(eng, agg_r, evt->l4_proto, out);
            }
        }
    }

    /* Module 2: Multi-timescale asymmetric egress & covert channel evaluation */
    if ((eng->cfg_flags & HW_BEH_CFG_ENABLE_EXFIL) && lst) {
        evaluate_lineage_exfil(eng, lst, evt, out);
    }

    return 0;
}

int hw_beh_eval_beacon(hw_beh_engine_t *eng,
                       uint64_t lineage_id,
                       uint64_t dst_key,
                       uint8_t is_aggregate,
                       hw_beh_verdict_t *out) {
    if (!eng || !out) return -1;
    memset(out, 0, sizeof(*out));
    out->beacon_pvalue = 1.0f;
    out->beacon_martingale = 1.0f;

    hw_beacon_ring_t *r = is_aggregate
                              ? lookup_or_alloc_agg_ring(eng, lineage_id, 0, 0)
                              : lookup_or_alloc_pair_ring(eng, lineage_id, dst_key, 0, 0);
    if (!r) return 1; /* Not found */

    evaluate_beacon_ring(eng, r, HW_BEH_L4_TCP, out);
    return 0;
}

int hw_beh_query_exfil(hw_beh_engine_t *eng,
                       uint64_t lineage_id,
                       uint64_t now_ns,
                       hw_beh_verdict_t *out) {
    if (!eng || !out) return -1;
    memset(out, 0, sizeof(*out));

    hw_lineage_state_t *lst = lookup_or_alloc_lineage(eng, lineage_id, now_ns, 0);
    if (!lst) return 1;

    decay_lineage_windows(lst, now_ns);
    evaluate_lineage_exfil(eng, lst, NULL, out);
    return 0;
}

/* -------------------------------------------------------------------------
 * Module 3: Interactive Bidirectional Frame-Cadence Detector (H7)
 * ------------------------------------------------------------------------- */

int hw_beh_on_shell_frame(hw_beh_engine_t *eng,
                          const hw_beh_shell_evt_t *evt,
                          hw_beh_verdict_t *out) {
    if (!eng || !evt) return -1;
    if (out) memset(out, 0, sizeof(*out));

    eng->stats.shell_frames_total++;

    if (!(eng->cfg_flags & HW_BEH_CFG_ENABLE_SHELL)) {
        return 0;
    }

    /* Gaming UDP / WebRTC UDP is never TCP PSH interactive shell cadence */
    if (evt->l4_proto != HW_BEH_L4_TCP) {
        if (out) out->flags |= HW_BEH_FLAG_BENIGN_EXEMPT;
        return 0;
    }

    /* Ignore zero-length pure ACKs */
    if (evt->payload_len == 0U) {
        return 0;
    }

    /* Look up sticky lineage taint before applying benign shell/WebSocket exemptions */
    hw_lineage_state_t *lst_t = lookup_or_alloc_lineage(eng, evt->lineage_id, evt->now_ns, 0);
    uint32_t eff_taint = evt->taint_mask | (lst_t ? lst_t->taint_mask : 0U);
    if (lst_t && evt->taint_mask != 0U) {
        lst_t->taint_mask |= evt->taint_mask;
    }

    /* Strict 0.0% FPR exemption for verified untainted OpenSSH client */
    if (evt->cap_class == HW_CAP_SSH_CLIENT &&
        evt->prov_tier <= HW_BEH_PROV_TIER1_SYSTEM_LOCAL &&
        eff_taint == 0U) {
        if (out) out->flags |= HW_BEH_FLAG_BENIGN_EXEMPT;
        return 0;
    }

    /* Strict 0.0% FPR exemption for verified untainted browser / chat WebSocket */
    if ((evt->cap_class == HW_CAP_WEB_BROWSER || evt->cap_class == HW_CAP_MAIL_CHAT) &&
        evt->prov_tier <= HW_BEH_PROV_TIER1_SYSTEM_LOCAL &&
        eff_taint == 0U &&
        !(evt->flags & HW_EVT_FLAG_INTERPRETER)) {
        if (out) out->flags |= HW_BEH_FLAG_BENIGN_EXEMPT;
        return 0;
    }

    hw_shell_flow_t *f = lookup_or_alloc_shell(eng, evt->flow_id, evt->lineage_id, evt->now_ns);
    if (!f) return -1;

    f->taint_mask |= eff_taint;
    f->flags |= evt->flags;
    f->cap_class = evt->cap_class;
    f->prov_tier = evt->prov_tier;
    f->dst_port = evt->dst_port;

    if (f->total_frames == 0U) {
        f->last_dir = evt->dir;
        f->last_len = evt->payload_len;
        f->last_ts_ns = evt->now_ns;
        f->last_flip_ts_ns = evt->now_ns;
        f->same_dir_run = 1U;
        f->same_dir_bytes = evt->payload_len;
        f->total_frames = 1U;
        return 0;
    }

    uint64_t gap_ns = (evt->now_ns >= f->last_ts_ns) ? (evt->now_ns - f->last_ts_ns) : 0ULL;
    uint64_t gap_ms = gap_ns / 1000000ULL;

    f->total_frames++;

    if (evt->dir == f->last_dir) {
        f->same_dir_bytes += evt->payload_len;
        /* Ignore tiny interleaved keepalive/heartbeat frames when counting bulk runs,
         * while still detecting genuine HTTP/2 bulk multi-frame bursts. */
        if (evt->payload_len > 48U || f->same_dir_bytes > 1536U) {
            f->same_dir_run++;
            if (f->same_dir_run == 5U && f->same_dir_bytes >= 2048U) {
                /* Repeated unidirectional multi-frame bulk bursts indicate HTTP/2 multiplexing */
                f->multiplex_bursts++;
            }
        }
    } else {
        /* Direction flip! */
        f->total_flips++;

        int qualifying_turn = 0;
        int is_tls_or_susp = ((f->flags & (HW_EVT_FLAG_TLS | HW_EVT_FLAG_INTERPRETER)) != 0U) ||
                             (f->taint_mask != 0U) ||
                             (f->cap_class == HW_CAP_SCRIPT_CLI) ||
                             (f->prov_tier >= HW_BEH_PROV_TIER3_UNTRUSTED);
        uint32_t cmd_max = is_tls_or_susp ? 256U : 128U;

        if (f->same_dir_run <= 3U && gap_ms <= 30000ULL) {
            /* Interactive turn: one side is a small or padded command/keystroke (1..cmd_max B)
             * and the opposite side is a bounded echo/response (1..4096 B). */
            int out_small_in_resp = (f->last_dir == HW_BEH_DIR_OUT && evt->dir == HW_BEH_DIR_IN &&
                                     f->last_len >= 1U && f->last_len <= cmd_max &&
                                     evt->payload_len >= 1U && evt->payload_len <= 2048U);
            int in_small_out_resp = (f->last_dir == HW_BEH_DIR_IN && evt->dir == HW_BEH_DIR_OUT &&
                                     f->last_len >= 1U && f->last_len <= cmd_max &&
                                     evt->payload_len >= 1U && evt->payload_len <= 4096U);
            int resp_to_next_cmd  = (evt->payload_len >= 1U && evt->payload_len <= cmd_max &&
                                     f->last_len >= 1U && f->last_len <= 4096U);
            if (out_small_in_resp || in_small_out_resp || resp_to_next_cmd) {
                qualifying_turn = 1;
            }
        }

        if (qualifying_turn) {
            f->alt_turns++;
            if (gap_ms >= 100ULL && gap_ms <= 30000ULL) {
                f->think_gaps++;
            } else if (gap_ms >= 1ULL && gap_ms <= 250ULL) {
                f->fast_echo_turns++;
            }
        }

        f->last_dir = evt->dir;
        f->same_dir_run = 1U;
        f->same_dir_bytes = evt->payload_len;
        f->last_flip_ts_ns = evt->now_ns;
    }

    f->last_len = evt->payload_len;
    f->last_ts_ns = evt->now_ns;

    /* Evaluate interactive shell score */
    double denom = (double)(f->total_flips + f->multiplex_bursts * 2U);
    double purity = (denom > 0.0) ? ((double)f->alt_turns / denom) : 0.0;

    int is_stdin_sock = (f->taint_mask & HW_TAINT_STDIN_IS_SOCK) != 0U;
    int is_interpreter = (f->flags & HW_EVT_FLAG_INTERPRETER) != 0U ||
                         f->cap_class == HW_CAP_SCRIPT_CLI;
    int is_tainted = (f->taint_mask != 0U);
    int is_untrusted = (f->prov_tier >= HW_BEH_PROV_TIER3_UNTRUSTED ||
                        f->cap_class == HW_CAP_UNTRUSTED ||
                        f->cap_class == HW_CAP_OFFLINE_APP);
    int is_tls = (f->flags & HW_EVT_FLAG_TLS) != 0U;

    double score = 0.0;
    if (f->alt_turns >= 6U && f->think_gaps >= 2U && purity >= 0.55) {
        score = 45.0 + 4.0 * (double)(f->alt_turns - 6U);
        if (score > 70.0) score = 70.0;
        if (is_stdin_sock)  score += 25.0;
        if (is_tainted)     score += 15.0;
        if (is_interpreter) score += 12.0;
        if (is_untrusted)   score += 12.0;
        if (score > 100.0)  score = 100.0;
    }
    f->last_score = (float)score;

    uint8_t act = HW_BEH_ACT_PASS;
    uint16_t reason = HW_BEH_REASON_OK;

    if (f->alt_turns >= 6U && f->think_gaps >= 2U && purity >= 0.55) {
        if (is_stdin_sock || is_tainted || is_untrusted ||
            (is_interpreter && f->alt_turns >= 8U) || score >= 72.0) {
            act = HW_BEH_ACT_BLOCK;
            reason = is_tls ? HW_BEH_REASON_TLS_REVERSE_SHELL
                            : HW_BEH_REASON_INTERACTIVE_SHELL;
            eng->stats.shell_blocks++;
        } else if (is_interpreter || f->cap_class != HW_CAP_SSH_CLIENT) {
            act = HW_BEH_ACT_ALERT;
            reason = is_tls ? HW_BEH_REASON_TLS_REVERSE_SHELL
                            : HW_BEH_REASON_INTERACTIVE_SHELL;
            eng->stats.shell_alerts++;
        }
    }

    if (out) {
        out->action = act;
        out->reason = reason;
        out->shell_alt_turns = f->alt_turns;
        out->shell_think_gaps = f->think_gaps;
        out->shell_score = f->last_score;
        if (is_tls)        out->flags |= HW_BEH_FLAG_SHELL_TLS;
        if (is_stdin_sock) out->flags |= HW_BEH_FLAG_SHELL_STDIN_SOCK;
    }

    return 0;
}

/* -------------------------------------------------------------------------
 * Module 4: Topology, Metadata-Endpoint, East-West & Control-Plane Guard (H8)
 * ------------------------------------------------------------------------- */

int hw_beh_on_connect_event(hw_beh_engine_t *eng,
                            const hw_beh_conn_evt_t *evt,
                            hw_beh_verdict_t *out) {
    if (!eng || !evt) return -1;
    if (out) memset(out, 0, sizeof(*out));

    eng->stats.conn_events_total++;

    if (!(eng->cfg_flags & HW_BEH_CFG_ENABLE_TOPOLOGY)) {
        return 0;
    }

    uint8_t cfam = HW_BEH_AF_INET;
    uint8_t cip[16];
    uint8_t was_mapped = 0;
    canonicalize_ip(evt->family, evt->dst_ip, &cfam, cip, &was_mapped);
    uint8_t scope = classify_canonical_ip(cfam, cip);

    if (out) {
        out->scope = scope;
        if (was_mapped) out->flags |= HW_BEH_FLAG_IPV4_MAPPED;
    }

    /* Look up sticky lineage taint BEFORE Cloud Metadata & Control-Plane gates */
    hw_lineage_state_t *existing_lst = lookup_or_alloc_lineage(eng, evt->lineage_id, evt->now_ns, 0);
    uint32_t eff_taint = evt->taint_mask | (existing_lst ? existing_lst->taint_mask : 0U);
    if (existing_lst && evt->taint_mask != 0U) {
        existing_lst->taint_mask |= evt->taint_mask;
    }

    /* 4A. Cloud Metadata Endpoint Gate (Strict untainted Tier-0 HW_CAP_CLOUD_AGENT only) */
    if (check_cloud_metadata_gate(eng, scope, evt->cap_class, evt->prov_tier,
                                  eff_taint, was_mapped, out)) {
        return 0;
    }

    /* 4C. Host Docker (2375/2376) & Kubernetes (6443/10250) Control-Plane Guard */
    if (is_ctrl_plane_port(evt->dst_port) &&
        (scope == HW_SCOPE_INTERNAL_LAN || scope == HW_SCOPE_LINK_LOCAL ||
         scope == HW_SCOPE_LOOPBACK || scope == HW_SCOPE_CGNAT_MESH)) {
        if (out) out->flags |= HW_BEH_FLAG_CTRL_PLANE_PORT;

        int ctrl_authorized =
            (eff_taint == 0U &&
             evt->prov_tier <= HW_BEH_PROV_TIER1_SYSTEM_LOCAL &&
             (evt->cap_class == HW_CAP_DEV_TOOL ||
              evt->cap_class == HW_CAP_CLOUD_AGENT ||
              evt->cap_class == HW_CAP_SERVER_DAEMON));

        if (!ctrl_authorized) {
            eng->stats.ctrl_plane_blocks++;
            if (out) {
                out->action = HW_BEH_ACT_BLOCK;
                out->reason = HW_BEH_REASON_CTRL_PLANE_DENIED;
            }
            return 0;
        }
    }

    /* Only track East-West fan-out for internal / link-local / CGNAT scopes */
    int is_internal = (scope == HW_SCOPE_INTERNAL_LAN || scope == HW_SCOPE_LINK_LOCAL);
    int is_cgnat = (scope == HW_SCOPE_CGNAT_MESH);

    if (!is_internal && !is_cgnat) {
        /* Multicast (e.g., mDNS 224.0.0.251/ff02::fb), loopback, public WAN */
        if (scope == HW_SCOPE_MULTICAST && out) {
            out->flags |= HW_BEH_FLAG_BENIGN_EXEMPT;
        }
        return 0;
    }

    /* Benign LAN discovery (mDNS 5353, CUPS 631) — 0.0% FPR */
    if (is_benign_lan_discovery_port(evt->dst_port) &&
        eff_taint == 0U &&
        evt->cap_class != HW_CAP_OFFLINE_APP) {
        if (out) out->flags |= HW_BEH_FLAG_BENIGN_EXEMPT;
        return 0;
    }

    /* WireGuard / Tailscale mesh peers (HW_CAP_VPN_TUNNEL, untainted) — 0.0% FPR */
    if (evt->cap_class == HW_CAP_VPN_TUNNEL &&
        evt->prov_tier <= HW_BEH_PROV_TIER1_SYSTEM_LOCAL &&
        eff_taint == 0U &&
        !is_admin_lateral_port(evt->dst_port)) {
        if (out) out->flags |= HW_BEH_FLAG_BENIGN_EXEMPT;
        return 0;
    }

    hw_lineage_state_t *lst = existing_lst
                                  ? existing_lst
                                  : lookup_or_alloc_lineage(eng, evt->lineage_id, evt->now_ns, 1);
    if (!lst) return -1;

    lst->last_seen_ns = evt->now_ns;
    lst->cap_class = evt->cap_class;
    lst->prov_tier = evt->prov_tier;
    lst->taint_mask |= eff_taint;

    /* Maintain 60s short burst counters without wiping the 15-minute sliding pair table */
    if (evt->now_ns > lst->ew_win_start_ns + HW_EW_WIN_NS) {
        lst->ew_win_start_ns = evt->now_ns;
        lst->ew_total_conns = 0;
        lst->ew_failed_conns = 0;
        lst->ew_admin_conns = 0;
    }

    uint32_t host_hash = (uint32_t)hash_dst_key(eng->k0, eng->k1, cfam, cip, 0);
    int failed = ((evt->flags & (HW_CONN_FLAG_FAILED_RST | HW_CONN_FLAG_FAILED_TIMEOUT)) != 0U);
    int admin_port = is_admin_lateral_port(evt->dst_port);

    if (out && admin_port) out->flags |= HW_BEH_FLAG_ADMIN_PORT;

    lst->ew_total_conns++;
    if (failed) lst->ew_failed_conns++;
    if (admin_port) lst->ew_admin_conns++;

    /* Insert or refresh (host_hash, dst_port) in bounded 32-slot sliding table (15m TTL) */
    int found_idx = -1;
    int expired_idx = -1;
    for (uint32_t i = 0; i < HW_EW_PAIR_SLOTS; i++) {
        uint64_t ets = lst->ew_pairs[i].ts_ns;
        int is_live = (ets != 0ULL && evt->now_ns <= ets + HW_EW_SLOW_WIN_NS);
        if (is_live &&
            lst->ew_pairs[i].host_hash == host_hash &&
            lst->ew_pairs[i].dst_port == evt->dst_port) {
            found_idx = (int)i;
            break;
        }
        if (!is_live && expired_idx < 0) {
            expired_idx = (int)i;
        }
    }
    if (found_idx >= 0) {
        lst->ew_pairs[found_idx].ts_ns = evt->now_ns;
        if (failed) lst->ew_pairs[found_idx].failed = 1;
    } else {
        uint32_t idx = (expired_idx >= 0)
                           ? (uint32_t)expired_idx
                           : (lst->ew_pair_cursor & (HW_EW_PAIR_SLOTS - 1U));
        lst->ew_pairs[idx].ts_ns = evt->now_ns;
        lst->ew_pairs[idx].host_hash = host_hash;
        lst->ew_pairs[idx].dst_port = evt->dst_port;
        lst->ew_pairs[idx].is_admin = (uint8_t)admin_port;
        lst->ew_pairs[idx].failed = (uint8_t)failed;
        lst->ew_pair_cursor++;
    }

    /* Count exact distinct hosts, ports, pairs & admin hosts across BOTH 60s and 15m horizons */
    uint32_t uniq_hosts_60[HW_EW_PAIR_SLOTS];
    uint16_t uniq_ports_60[HW_EW_PAIR_SLOTS];
    uint32_t uniq_admin_60[HW_EW_PAIR_SLOTS];
    uint32_t n_hosts = 0, n_ports = 0, n_pairs = 0, n_admin_hosts = 0;

    uint32_t uniq_hosts_15[HW_EW_PAIR_SLOTS];
    uint16_t uniq_ports_15[HW_EW_PAIR_SLOTS];
    uint32_t uniq_admin_15[HW_EW_PAIR_SLOTS];
    uint32_t n_hosts_15 = 0, n_ports_15 = 0, n_pairs_15 = 0, n_admin_15 = 0, n_failed_15 = 0;

    for (uint32_t i = 0; i < HW_EW_PAIR_SLOTS; i++) {
        const hw_ew_pair_entry_t *e = &lst->ew_pairs[i];
        if (e->ts_ns == 0ULL || evt->now_ns > e->ts_ns + HW_EW_SLOW_WIN_NS) continue;
        n_pairs_15++;
        if (e->failed) n_failed_15++;

        int h15 = 0;
        for (uint32_t j = 0; j < n_hosts_15; j++) {
            if (uniq_hosts_15[j] == e->host_hash) { h15 = 1; break; }
        }
        if (!h15) uniq_hosts_15[n_hosts_15++] = e->host_hash;

        int p15 = 0;
        for (uint32_t j = 0; j < n_ports_15; j++) {
            if (uniq_ports_15[j] == e->dst_port) { p15 = 1; break; }
        }
        if (!p15) uniq_ports_15[n_ports_15++] = e->dst_port;

        if (e->is_admin) {
            int ah15 = 0;
            for (uint32_t j = 0; j < n_admin_15; j++) {
                if (uniq_admin_15[j] == e->host_hash) { ah15 = 1; break; }
            }
            if (!ah15) uniq_admin_15[n_admin_15++] = e->host_hash;
        }

        if (evt->now_ns <= e->ts_ns + HW_EW_WIN_NS) {
            n_pairs++;
            int h_seen = 0;
            for (uint32_t j = 0; j < n_hosts; j++) {
                if (uniq_hosts_60[j] == e->host_hash) { h_seen = 1; break; }
            }
            if (!h_seen) uniq_hosts_60[n_hosts++] = e->host_hash;

            int p_seen = 0;
            for (uint32_t j = 0; j < n_ports; j++) {
                if (uniq_ports_60[j] == e->dst_port) { p_seen = 1; break; }
            }
            if (!p_seen) uniq_ports_60[n_ports++] = e->dst_port;

            if (e->is_admin) {
                int ah_seen = 0;
                for (uint32_t j = 0; j < n_admin_hosts; j++) {
                    if (uniq_admin_60[j] == e->host_hash) { ah_seen = 1; break; }
                }
                if (!ah_seen) uniq_admin_60[n_admin_hosts++] = e->host_hash;
            }
        }
    }

    float fail_ratio = (lst->ew_total_conns > 0U)
                           ? ((float)lst->ew_failed_conns / (float)lst->ew_total_conns)
                           : 0.0f;
    float fail_ratio_15 = (n_pairs_15 > 0U)
                              ? ((float)n_failed_15 / (float)n_pairs_15)
                              : 0.0f;

    if (out) {
        out->ew_distinct_hosts = (n_hosts_15 > n_hosts) ? n_hosts_15 : n_hosts;
        out->ew_distinct_ports = (n_ports_15 > n_ports) ? n_ports_15 : n_ports;
        out->ew_distinct_pairs = (n_pairs_15 > n_pairs) ? n_pairs_15 : n_pairs;
        out->ew_failed_ratio   = (fail_ratio_15 > fail_ratio) ? fail_ratio_15 : fail_ratio;
    }

    /* Legitimate verified OpenSSH administration to known servers (0.0% FPR) */
    if (evt->cap_class == HW_CAP_SSH_CLIENT &&
        evt->prov_tier <= HW_BEH_PROV_TIER1_SYSTEM_LOCAL &&
        lst->taint_mask == 0U &&
        evt->dst_port == 22U &&
        n_hosts_15 <= 6U &&
        fail_ratio < 0.35f &&
        fail_ratio_15 < 0.35f) {
        if (out) out->flags |= HW_BEH_FLAG_BENIGN_EXEMPT;
        return 0;
    }

    /* Decision rules for Fast (60s) & Low-and-Slow (15m) East-West Sweeps */
    uint8_t act = HW_BEH_ACT_PASS;
    uint16_t reason = HW_BEH_REASON_OK;

    int is_restricted_class = (lst->taint_mask != 0U ||
                               evt->prov_tier >= HW_BEH_PROV_TIER3_UNTRUSTED ||
                               evt->cap_class == HW_CAP_WEB_BROWSER ||
                               evt->cap_class == HW_CAP_OFFLINE_APP ||
                               evt->cap_class == HW_CAP_UNTRUSTED ||
                               evt->cap_class == HW_CAP_CONTAINER);

    /* Rule 1: Multi-host admin-port probing or restricted-lineage lateral pivot */
    if (admin_port) {
        if (is_restricted_class &&
            (n_admin_hosts >= 2U || n_admin_15 >= 2U || evt->dst_port == 445U ||
             evt->dst_port == 5985U || evt->dst_port == 5986U ||
             evt->dst_port == 3389U)) {
            act = HW_BEH_ACT_BLOCK;
            reason = HW_BEH_REASON_ADMIN_PORT_PROBE;
        } else if ((n_admin_hosts >= 3U && (fail_ratio >= 0.40f || evt->cap_class == HW_CAP_SCRIPT_CLI)) ||
                   (n_admin_15 >= 4U && (n_failed_15 >= 2U || evt->cap_class == HW_CAP_SCRIPT_CLI))) {
            act = HW_BEH_ACT_BLOCK;
            reason = HW_BEH_REASON_ADMIN_PORT_PROBE;
        } else if (n_admin_hosts >= 4U || n_admin_15 >= 5U) {
            act = HW_BEH_ACT_BLOCK;
            reason = HW_BEH_REASON_ADMIN_PORT_PROBE;
        }
    }

    /* Rule 2: Fast (60s) & Low-and-Slow (15m) horizontal/vertical sweeps & RST storms */
    if (act < HW_BEH_ACT_BLOCK) {
        if (n_hosts >= 8U || n_ports >= 10U || n_pairs >= 12U) {
            act = HW_BEH_ACT_BLOCK;
            reason = HW_BEH_REASON_EAST_WEST_SWEEP;
        } else if (lst->ew_failed_conns >= 5U && fail_ratio >= 0.55f && n_pairs >= 5U) {
            act = HW_BEH_ACT_BLOCK;
            reason = HW_BEH_REASON_EAST_WEST_SWEEP;
        } else if (is_restricted_class && (n_hosts >= 5U || n_ports >= 6U) && fail_ratio >= 0.40f) {
            act = HW_BEH_ACT_BLOCK;
            reason = HW_BEH_REASON_EAST_WEST_SWEEP;
        } else if (n_hosts_15 >= 10U ||
                   (n_hosts_15 >= 8U && n_failed_15 >= 6U && fail_ratio_15 >= 0.55f) ||
                   (n_ports_15 >= 12U && n_failed_15 >= 6U && fail_ratio_15 >= 0.55f) ||
                   (is_restricted_class && (n_hosts_15 >= 6U || n_ports_15 >= 8U) && fail_ratio_15 >= 0.40f)) {
            act = HW_BEH_ACT_BLOCK;
            reason = HW_BEH_REASON_EAST_WEST_SWEEP;
        }
    }

    if (act >= HW_BEH_ACT_BLOCK) {
        eng->stats.east_west_blocks++;
    }

    if (out) {
        out->action = act;
        out->reason = reason;
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * Module 4B: L2/L3 Neighbor-Binding & IPv6 Router Advertisement Guard (H8)
 * ------------------------------------------------------------------------- */

static void register_gw_mac(hw_beh_engine_t *eng, uint32_t iface_id, const uint8_t mac[6]) {
    hw_gw_iface_t *slot = NULL;
    for (uint32_t i = 0; i < HW_GW_IFACE_SLOTS; i++) {
        if (eng->gw_ifaces[i].occupied && eng->gw_ifaces[i].iface_id == iface_id) {
            slot = &eng->gw_ifaces[i];
            break;
        }
        if (!eng->gw_ifaces[i].occupied && !slot) {
            slot = &eng->gw_ifaces[i];
        }
    }
    if (!slot) return;
    if (!slot->occupied) {
        memset(slot, 0, sizeof(*slot));
        slot->occupied = 1;
        slot->iface_id = iface_id;
    }
    for (uint8_t j = 0; j < slot->mac_count; j++) {
        if (memcmp(slot->macs[j], mac, 6) == 0) return;
    }
    if (slot->mac_count < HW_GW_MACS_PER_IF) {
        memcpy(slot->macs[slot->mac_count], mac, 6);
        slot->mac_count++;
    } else {
        /* Overwrite oldest on authorized update */
        memcpy(slot->macs[0], mac, 6);
    }
}

static int is_registered_gw_mac(const hw_beh_engine_t *eng, uint32_t iface_id,
                                const uint8_t mac[6], int *iface_has_gw) {
    *iface_has_gw = 0;
    for (uint32_t i = 0; i < HW_GW_IFACE_SLOTS; i++) {
        if (eng->gw_ifaces[i].occupied && eng->gw_ifaces[i].iface_id == iface_id) {
            *iface_has_gw = (eng->gw_ifaces[i].mac_count > 0U);
            for (uint8_t j = 0; j < eng->gw_ifaces[i].mac_count; j++) {
                if (memcmp(eng->gw_ifaces[i].macs[j], mac, 6) == 0) {
                    return 1;
                }
            }
            return 0;
        }
    }
    return 0;
}

int hw_beh_on_l2_event(hw_beh_engine_t *eng,
                       const hw_beh_l2_evt_t *evt,
                       hw_beh_verdict_t *out) {
    if (!eng || !evt) return -1;
    if (out) memset(out, 0, sizeof(*out));

    eng->stats.l2_events_total++;

    if (!(eng->cfg_flags & HW_BEH_CFG_ENABLE_TOPOLOGY)) {
        return 0;
    }

    uint8_t cfam = HW_BEH_AF_INET;
    uint8_t cip[16];
    uint8_t was_mapped = 0;
    canonicalize_ip(evt->family, evt->ip, &cfam, cip, &was_mapped);

    int dhcp_auth = (evt->flags & HW_L2_FLAG_DHCP_AUTH) != 0U;
    int is_gw_flag = (evt->flags & HW_L2_FLAG_IS_GATEWAY) != 0U;

    /* Case 1: IPv6 Router Advertisement (ICMPv6 type 134) */
    if (evt->evt_type == HW_L2_IPV6_RA) {
        if (dhcp_auth) {
            register_gw_mac(eng, evt->iface_id, evt->mac);
            if (out) out->flags |= HW_BEH_FLAG_GATEWAY_PROTECTED | HW_BEH_FLAG_BENIGN_EXEMPT;
            return 0;
        }
        int iface_has_gw = 0;
        int gw_match = is_registered_gw_mac(eng, evt->iface_id, evt->mac, &iface_has_gw);
        if (gw_match) {
            if (out) out->flags |= HW_BEH_FLAG_GATEWAY_PROTECTED | HW_BEH_FLAG_BENIGN_EXEMPT;
            return 0;
        }
        /* Non-gateway MAC sending IPv6 RA -> Rogue RA! */
        eng->stats.rogue_ra_blocks++;
        if (out) {
            out->action = HW_BEH_ACT_BLOCK;
            out->reason = HW_BEH_REASON_ROGUE_IPV6_RA;
            out->flags |= HW_BEH_FLAG_GATEWAY_PROTECTED;
        }
        return 0;
    }

    /* Case 2: Authorized Pin / Initial Learning */
    if (evt->evt_type == HW_L2_LEARN_PIN) {
        hw_neighbor_entry_t *e = lookup_or_alloc_neighbor(eng, evt->iface_id, cfam, cip,
                                                          evt->now_ns, 1);
        if (!e) return -1;
        memcpy(e->mac, evt->mac, 6);
        e->last_seen_ns = evt->now_ns;
        e->pinned = 1;
        if (is_gw_flag) {
            e->is_gateway = 1;
            register_gw_mac(eng, evt->iface_id, evt->mac);
        }
        if (out) out->flags |= HW_BEH_FLAG_BENIGN_EXEMPT;
        return 0;
    }

    /* Case 3: Outbound ARP Request (records solicitation window) */
    if (evt->evt_type == HW_L2_ARP_REQUEST) {
        hw_neighbor_entry_t *e = lookup_or_alloc_neighbor(eng, evt->iface_id, cfam, cip,
                                                          evt->now_ns, 1);
        if (e) {
            e->pending_req_ns = evt->now_ns;
            e->last_seen_ns = evt->now_ns;
        }
        return 0;
    }

    /* Case 4: ARP Reply / Gratuitous ARP & IPv6 NDP Neighbor Advertisement */
    if (evt->evt_type == HW_L2_ARP_REPLY || evt->evt_type == HW_L2_NDP_NA) {
        hw_neighbor_entry_t *e = lookup_or_alloc_neighbor(eng, evt->iface_id, cfam, cip,
                                                          evt->now_ns, 0);
        if (!e) {
            /* Block unsolicited IPv6 NDP NA Override cache-injection for unseen neighbors */
            if (evt->evt_type == HW_L2_NDP_NA &&
                !dhcp_auth &&
                ((evt->flags & HW_L2_FLAG_GRATUITOUS) != 0U) &&
                ((evt->flags & HW_L2_FLAG_SOLICITED) == 0U)) {
                eng->stats.ndp_spoof_blocks++;
                if (out) {
                    out->action = HW_BEH_ACT_BLOCK;
                    out->reason = HW_BEH_REASON_NDP_SPOOF;
                    out->l2_flap_count = 1U;
                }
                return 0;
            }
            /* New neighbor binding */
            e = lookup_or_alloc_neighbor(eng, evt->iface_id, cfam, cip, evt->now_ns, 1);
            if (!e) return -1;
            memcpy(e->mac, evt->mac, 6);
            e->last_seen_ns = evt->now_ns;
            if (dhcp_auth) e->pinned = 1;
            if (is_gw_flag && dhcp_auth) {
                e->is_gateway = 1;
                register_gw_mac(eng, evt->iface_id, evt->mac);
            }
            return 0;
        }

        /* Entry exists — check if MAC was previously unbound (from ARP_REQUEST only) */
        int mac_zero = 1;
        for (int i = 0; i < 6; i++) {
            if (e->mac[i] != 0) { mac_zero = 0; break; }
        }
        if (mac_zero) {
            memcpy(e->mac, evt->mac, 6);
            e->last_seen_ns = evt->now_ns;
            e->pending_req_ns = 0ULL; /* Consume solicitation on first valid binding */
            if (dhcp_auth) e->pinned = 1;
            if (is_gw_flag && dhcp_auth) {
                e->is_gateway = 1;
                register_gw_mac(eng, evt->iface_id, evt->mac);
            }
            return 0;
        }

        /* Exact MAC match -> legitimate refresh */
        if (memcmp(e->mac, evt->mac, 6) == 0) {
            e->last_seen_ns = evt->now_ns;
            e->pending_req_ns = 0ULL;
            if (out) out->flags |= HW_BEH_FLAG_BENIGN_EXEMPT;
            return 0;
        }

        /* MAC CHANGED! */
        if (dhcp_auth) {
            /* Legitimate DHCP-authorized update */
            memcpy(e->mac, evt->mac, 6);
            e->last_seen_ns = evt->now_ns;
            e->pending_req_ns = 0ULL;
            e->pinned = 1;
            if (e->is_gateway || is_gw_flag) {
                e->is_gateway = 1;
                register_gw_mac(eng, evt->iface_id, evt->mac);
            }
            if (out) out->flags |= HW_BEH_FLAG_BENIGN_EXEMPT;
            return 0;
        }

        /* Never blindly trust attacker-controlled wire SOLICITED flag for MAC changes;
         * require a matching local outbound solicitation recorded within HW_ARP_REQ_TTL_NS. */
        int has_local_solicitation =
            (e->pending_req_ns != 0ULL && evt->now_ns >= e->pending_req_ns &&
             (evt->now_ns - e->pending_req_ns) <= HW_ARP_REQ_TTL_NS);

        int unsolicited = ((evt->flags & HW_L2_FLAG_GRATUITOUS) != 0U) || !has_local_solicitation;

        /* Block MAC changes on pinned/gateway entries OR unsolicited ARP/NDP spoofing! */
        if (e->is_gateway || e->pinned || unsolicited || evt->evt_type == HW_L2_NDP_NA) {
            e->flap_count++;
            if (evt->evt_type == HW_L2_NDP_NA) {
                eng->stats.ndp_spoof_blocks++;
            } else {
                eng->stats.arp_spoof_blocks++;
            }
            if (out) {
                out->action = HW_BEH_ACT_BLOCK;
                out->reason = (evt->evt_type == HW_L2_NDP_NA)
                                  ? HW_BEH_REASON_NDP_SPOOF
                                  : HW_BEH_REASON_ARP_SPOOF;
                out->l2_flap_count = e->flap_count;
                if (e->is_gateway) out->flags |= HW_BEH_FLAG_GATEWAY_PROTECTED;
            }
            return 0;
        }

        /* Locally-solicited non-pinned peer update */
        memcpy(e->mac, evt->mac, 6);
        e->last_seen_ns = evt->now_ns;
        e->pending_req_ns = 0ULL;
        return 0;
    }

    return -1;
}

/* =========================================================================
 * Native C11 High-Resolution Benchmark (Target < 500 ns p99 on Hot Paths)
 * ========================================================================= */

static inline uint64_t monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

static void compute_percentiles(uint64_t *samples, uint32_t n,
                                uint64_t *p50, uint64_t *p95, uint64_t *p99) {
    if (n == 0U) {
        *p50 = *p95 = *p99 = 0;
        return;
    }
    qsort(samples, n, sizeof(uint64_t), cmp_u64);
    *p50 = samples[(uint32_t)((uint64_t)n * 50ULL / 100ULL)];
    *p95 = samples[(uint32_t)((uint64_t)n * 95ULL / 100ULL)];
    uint32_t i99 = (uint32_t)((uint64_t)n * 99ULL / 100ULL);
    if (i99 >= n) i99 = n - 1U;
    *p99 = samples[i99];
}

int hw_beh_bench(uint32_t iters, hw_beh_bench_res_t *out) {
    if (!out) return -1;
    if (iters < 1000U) iters = 1000U;
    if (iters > 200000U) iters = 200000U;

    memset(out, 0, sizeof(*out));
    out->iters = iters;
    out->slab_bytes = sizeof(hw_beh_engine_t);
    out->beacon_ring_bytes = sizeof(hw_beacon_ring_t);

    hw_beh_engine_t *eng = hw_beh_create(HW_BEH_CFG_DEFAULT, 0x1122334455667788ULL,
                                         0x8877665544332211ULL);
    if (!eng) return -1;

    uint64_t *lats = (uint64_t *)malloc((size_t)iters * sizeof(uint64_t));
    if (!lats) {
        hw_beh_destroy(eng);
        return -1;
    }

    hw_beh_verdict_t v;

    /* 1. Hot-path O(1) Flow Event Update (DEFER_SPECTRAL = data-plane hot path) */
    hw_beh_flow_evt_t fevt;
    memset(&fevt, 0, sizeof(fevt));
    fevt.family = HW_BEH_AF_INET;
    fevt.dst_ip[0] = 198; fevt.dst_ip[1] = 51; fevt.dst_ip[2] = 100; fevt.dst_ip[3] = 42;
    fevt.l4_proto = HW_BEH_L4_TCP;
    fevt.dst_port = 443;
    fevt.cap_class = HW_CAP_WEB_BROWSER;
    fevt.prov_tier = HW_BEH_PROV_TIER0_SIGNED_DISTRO;
    fevt.bytes_out = 256;
    fevt.bytes_in = 1400;
    fevt.flags = HW_EVT_FLAG_DEFER_SPECTRAL;

    /* Warmup */
    for (uint32_t i = 0; i < 512U; i++) {
        fevt.lineage_id = (i & 63U) + 1ULL;
        fevt.now_ns = 1000000000ULL + (uint64_t)i * 60000000000ULL;
        hw_beh_on_flow_event(eng, &fevt, &v);
    }

    uint64_t t_batch_start = monotonic_ns();
    for (uint32_t i = 0; i < iters; i++) {
        fevt.lineage_id = (i & 63U) + 1ULL;
        fevt.now_ns = 50000000000ULL + (uint64_t)i * 1000000000ULL;
        uint64_t t0 = monotonic_ns();
        hw_beh_on_flow_event(eng, &fevt, &v);
        uint64_t t1 = monotonic_ns();
        lats[i] = t1 - t0;
    }
    uint64_t t_batch_end = monotonic_ns();
    double batch_sec = (double)(t_batch_end - t_batch_start) * 1e-9;
    out->flow_eps = (batch_sec > 1e-9) ? ((double)iters / batch_sec) : 0.0;
    compute_percentiles(lats, iters, &out->flow_p50_ns, &out->flow_p95_ns, &out->flow_p99_ns);

    /* 2. Hot-path Module 3 Shell Frame Update */
    hw_beh_shell_evt_t sevt;
    memset(&sevt, 0, sizeof(sevt));
    sevt.l4_proto = HW_BEH_L4_TCP;
    sevt.tcp_flags = HW_BEH_TCP_PSH | HW_BEH_TCP_ACK;
    sevt.dst_port = 443;
    sevt.cap_class = HW_CAP_SCRIPT_CLI;
    sevt.prov_tier = HW_BEH_PROV_TIER2_USER_TRUSTED;

    for (uint32_t i = 0; i < iters; i++) {
        sevt.flow_id = (i & 63U) + 100ULL;
        sevt.lineage_id = (i & 63U) + 100ULL;
        sevt.dir = (uint8_t)(i & 1U);
        sevt.payload_len = (i & 1U) ? 128U : 24U;
        sevt.now_ns = 1000000000ULL + (uint64_t)i * 500000000ULL;
        uint64_t t0 = monotonic_ns();
        hw_beh_on_shell_frame(eng, &sevt, &v);
        uint64_t t1 = monotonic_ns();
        lats[i] = t1 - t0;
    }
    compute_percentiles(lats, iters, &out->shell_p50_ns, &out->shell_p95_ns, &out->shell_p99_ns);

    /* 3. Hot-path Module 4 Topology / Connect Guard */
    hw_beh_conn_evt_t cevt;
    memset(&cevt, 0, sizeof(cevt));
    cevt.family = HW_BEH_AF_INET;
    cevt.dst_ip[0] = 10; cevt.dst_ip[1] = 0; cevt.dst_ip[2] = 0; cevt.dst_ip[3] = 5;
    cevt.l4_proto = HW_BEH_L4_TCP;
    cevt.dst_port = 443;
    cevt.cap_class = HW_CAP_CONTAINER;
    cevt.prov_tier = HW_BEH_PROV_TIER0_SIGNED_DISTRO;

    for (uint32_t i = 0; i < iters; i++) {
        cevt.lineage_id = (i & 63U) + 200ULL;
        cevt.now_ns = 1000000000ULL + (uint64_t)i * 1000000ULL;
        uint64_t t0 = monotonic_ns();
        hw_beh_on_connect_event(eng, &cevt, &v);
        uint64_t t1 = monotonic_ns();
        lats[i] = t1 - t0;
    }
    compute_percentiles(lats, iters, &out->conn_p50_ns, &out->conn_p95_ns, &out->conn_p99_ns);

    /* 4. Hot-path Module 4 L2/L3 Neighbor Guard */
    hw_beh_l2_evt_t levt;
    memset(&levt, 0, sizeof(levt));
    levt.iface_id = 1;
    levt.family = HW_BEH_AF_INET;
    levt.ip[0] = 192; levt.ip[1] = 168; levt.ip[2] = 1; levt.ip[3] = 1;
    levt.mac[0] = 0x00; levt.mac[1] = 0x11; levt.mac[2] = 0x22;
    levt.mac[3] = 0x33; levt.mac[4] = 0x44; levt.mac[5] = 0x55;
    levt.evt_type = HW_L2_LEARN_PIN;
    levt.flags = HW_L2_FLAG_IS_GATEWAY;
    hw_beh_on_l2_event(eng, &levt, &v);

    levt.evt_type = HW_L2_ARP_REPLY;
    levt.flags = HW_L2_FLAG_SOLICITED;
    for (uint32_t i = 0; i < iters; i++) {
        levt.now_ns = 1000000000ULL + (uint64_t)i * 1000000ULL;
        uint64_t t0 = monotonic_ns();
        hw_beh_on_l2_event(eng, &levt, &v);
        uint64_t t1 = monotonic_ns();
        lats[i] = t1 - t0;
    }
    compute_percentiles(lats, iters, &out->l2_p50_ns, &out->l2_p95_ns, &out->l2_p99_ns);

    /* 5. Async Full 64-Sample Spectral Beacon Evaluation */
    hw_beh_reset(eng);
    fevt.lineage_id = 9999ULL;
    fevt.dst_key = 7777ULL;
    fevt.cap_class = HW_CAP_UNTRUSTED;
    fevt.prov_tier = HW_BEH_PROV_TIER3_UNTRUSTED;
    fevt.bytes_out = 128;
    fevt.bytes_in = 128;
    fevt.flags = HW_EVT_FLAG_DEFER_SPECTRAL;
    for (uint32_t i = 0; i < 64U; i++) {
        fevt.now_ns = 1000000000ULL + (uint64_t)i * 60000000000ULL;
        hw_beh_on_flow_event(eng, &fevt, &v);
    }

    uint32_t eval_iters = (iters > 2000U) ? 2000U : iters;
    for (uint32_t i = 0; i < eval_iters; i++) {
        uint64_t t0 = monotonic_ns();
        hw_beh_eval_beacon(eng, 9999ULL, 7777ULL, 0, &v);
        uint64_t t1 = monotonic_ns();
        lats[i] = t1 - t0;
    }
    compute_percentiles(lats, eval_iters, &out->eval_p50_ns, &out->eval_p95_ns, &out->eval_p99_ns);

    free(lats);
    hw_beh_destroy(eng);
    return 0;
}
