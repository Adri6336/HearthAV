/*
 * HearthWall Pillar B — Zero-Trust Process-Lineage Cryptographic Socket Identity
 * & Dual-Plane Cross-View Integrity Engine (C11, Fixed-Slab, Zero-Malloc Hot Path)
 */

#define _POSIX_C_SOURCE 200809L

#include "hw_identity_engine.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* =========================================================================
 * Fixed-Slab Dimensions (Total <= 12 MiB, Zero Runtime Heap Allocation)
 * ========================================================================= */

#define HW_ID_TASK_BUCKETS 4096U
#define HW_ID_TASK_WAYS    4U
#define HW_ID_TASK_SLOTS   (HW_ID_TASK_BUCKETS * HW_ID_TASK_WAYS) /* 16,384 */

#define HW_ID_SOCK_BUCKETS 8192U
#define HW_ID_SOCK_WAYS    4U
#define HW_ID_SOCK_SLOTS   (HW_ID_SOCK_BUCKETS * HW_ID_SOCK_WAYS) /* 32,768 */

#define HW_ID_PORT_BUCKETS 1024U
#define HW_ID_PORT_WAYS    4U
#define HW_ID_PORT_SLOTS   (HW_ID_PORT_BUCKETS * HW_ID_PORT_WAYS) /* 4,096 */

#define HW_ID_CV_BUCKETS   4096U
#define HW_ID_CV_WAYS      4U
#define HW_ID_CV_SLOTS     (HW_ID_CV_BUCKETS * HW_ID_CV_WAYS)     /* 16,384 */

/* Taint groups for fast-path and loopback exemption decisions */
#define HW_TAINT_FASTPATH_DISQUALIFY (HW_TAINT_ALL_15 & ~HW_TAINT_IO_URING_NET)

/* Severe taints that are NEVER exempt even on loopback */
#define HW_TAINT_NEVER_LOOPBACK_EXEMPT ( \
    HW_TAINT_MEMFD                |      \
    HW_TAINT_DELETED_EXE          |      \
    HW_TAINT_SCM_RIGHTS_UNTRUSTED |      \
    HW_TAINT_PRIV_ESC             |      \
    HW_TAINT_STDIN_IS_SOCK        |      \
    HW_TAINT_ANON_EXEC_MMAP       |      \
    HW_TAINT_BPF_TAMPER           |      \
    HW_TAINT_DOWNLOADS            |      \
    HW_TAINT_RAW_SOCK)

/* Taints allowed strictly on loopback-only (gdb/strace debug + local dev scripts) */
#define HW_TAINT_LOOPBACK_ONLY_ALLOWED ( \
    HW_TAINT_PTRACE               |      \
    HW_TAINT_UNVERIFIED_SCRIPT    |      \
    HW_TAINT_ENV_INJECT           |      \
    HW_TAINT_LD_PRELOAD           |      \
    HW_TAINT_UNPACKAGED           |      \
    HW_TAINT_IO_URING_NET)

/* Cross-view flow flags */
#define HW_CV_IN_USE        (1U << 0)
#define HW_CV_SEEN_XDP      (1U << 1)
#define HW_CV_SEEN_LSM      (1U << 2)
#define HW_CV_IS_LOOPBACK   (1U << 3)
#define HW_CV_GHOST_ALERTED (1U << 4)

/* Internal task_flags bitmask (stored in 1B field at offset 127 of hw_task_entry_t) */
#define HW_TASK_FLAG_HEARTHD     (1U << 0)
#define HW_TASK_FLAG_SENS_SPLICE (1U << 1)

/* Internal port_flags bitmask (stored in 1B field of hw_port_bind_entry_t) */
#define HW_PORT_FLAG_REUSEPORT (1U << 0)
#define HW_PORT_FLAG_WILDCARD  (1U << 1)

/* =========================================================================
 * Internal Fixed-Slab Records
 * ========================================================================= */

typedef struct hw_task_entry {
    uint64_t start_time_ns;           /* 0..7   */
    uint64_t parent_start_ns;         /* 8..15  */
    uint64_t cgroup_id;               /* 16..23 */
    uint64_t ino;                     /* 24..31 */
    uint8_t  binary_sha256_prefix[16];/* 32..47 */
    uint64_t lineage_hash;            /* 48..55 */
    uint64_t parent_lineage_hash;     /* 56..63 */
    uint64_t interpreter_script_hash; /* 64..71 */
    uint64_t gen_epoch;               /* 72..79 */
    uint64_t last_seen_seq;           /* 80..87 */
    uint32_t pid;                     /* 88..91 */
    uint32_t ppid;                    /* 92..95 */
    uint32_t uid;                     /* 96..99 */
    uint32_t euid;                    /* 100..103 */
    uint32_t dev;                     /* 104..107 */
    uint32_t daemon_caps;             /* 108..111 */
    uint32_t taint_mask;              /* 112..115 */
    uint32_t ancestor_taint;          /* 116..119 */
    uint16_t exec_depth;              /* 120..121 */
    uint8_t  provenance_tier;         /* 122 */
    uint8_t  cap_class;               /* 123 */
    uint8_t  prov_family_id;          /* 124 */
    uint8_t  is_interpreter;          /* 125 */
    uint8_t  in_use;                  /* 126 */
    uint8_t  task_flags;              /* 127: HW_TASK_FLAG_* */
} hw_task_entry_t;

_Static_assert(sizeof(hw_task_entry_t) == 128, "hw_task_entry_t 128B ABI");

typedef struct hw_port_bind_entry {
    uint64_t bind_key_hash;           /* 0..7   */
    uint64_t ino;                     /* 8..15  */
    uint8_t  binary_sha256_prefix[16];/* 16..31 */
    uint64_t owner_start_ns;          /* 32..39 */
    uint64_t cgroup_id;               /* 40..47 */
    uint64_t interpreter_script_hash; /* 48..55 */
    uint32_t dev;                     /* 56..59 */
    uint32_t uid;                     /* 60..63 */
    uint32_t owner_pid;               /* 64..67 */
    uint32_t owner_count;             /* 68..71 */
    uint16_t family;                  /* 72..73 */
    uint16_t protocol;                /* 74..75 */
    uint16_t local_port;              /* 76..77 */
    uint8_t  port_flags;              /* 78: HW_PORT_FLAG_* */
    uint8_t  in_use;                  /* 79 */
} hw_port_bind_entry_t;

_Static_assert(sizeof(hw_port_bind_entry_t) == 80, "hw_port_bind_entry_t 80B ABI");

typedef struct hw_cv_flow_entry {
    uint64_t flow_hash;               /* 0..7   */
    uint64_t first_xdp_ns;            /* 8..15  */
    uint64_t first_lsm_ns;            /* 16..23 */
    uint64_t last_seen_ns;            /* 24..31 */
    uint64_t sock_cookie;             /* 32..39 */
    uint32_t xdp_pkts;                /* 40..43 */
    uint32_t lsm_ops;                 /* 44..47 */
    uint16_t family;                  /* 48..49 */
    uint16_t proto;                   /* 50..51 */
    uint16_t sport;                   /* 52..53 */
    uint16_t dport;                   /* 54..55 */
    uint32_t flags;                   /* 56..59 */
    uint32_t reserved;                /* 60..63 */
} hw_cv_flow_entry_t;

_Static_assert(sizeof(hw_cv_flow_entry_t) == 64, "hw_cv_flow_entry_t 64B ABI");

typedef struct hw_hearthd_pin {
    uint64_t start_time_ns;
    uint64_t ino;
    uint8_t  sha256_prefix[16];
    uint32_t pid;
    uint32_t uid;
    uint32_t dev;
    uint32_t configured;
} hw_hearthd_pin_t;

struct hw_id_engine {
    uint64_t key_lo;
    uint64_t key_hi;
    uint64_t seq_clock;
    uint32_t global_policy_epoch;
    uint32_t reserved0;

    hw_hearthd_pin_t hearthd;

    /* Cross-view global counters & heartbeats */
    uint64_t cv_xdp_total_pkts;
    uint64_t cv_xdp_external_flows;
    uint64_t cv_lsm_total_ops;
    uint64_t cv_lsm_external_flows;
    uint64_t cv_last_xdp_ns;
    uint64_t cv_last_lsm_ns;
    uint64_t cv_bpf_tamper_count;
    uint64_t cv_nft_tamper_count;
    uint64_t cv_ghost_flows_total;

    hw_id_stats_t stats;

    /* Fixed-slab tables (~7.25 MiB total) */
    hw_task_entry_t      tasks[HW_ID_TASK_SLOTS];
    hw_sock_identity_t   sockets[HW_ID_SOCK_SLOTS];
    hw_port_bind_entry_t ports[HW_ID_PORT_SLOTS];
    hw_cv_flow_entry_t   cv_flows[HW_ID_CV_SLOTS];
};

_Static_assert(sizeof(struct hw_id_engine) <= 12U * 1024U * 1024U,
               "Total fixed slab must be <= 12 MiB");

/* =========================================================================
 * SipHash-2-4 (RFC / Reference, Zero UB, Little-Endian Safe)
 * ========================================================================= */

static inline uint64_t rotl64(uint64_t x, unsigned int b) {
    return (x << b) | (x >> (64U - b));
}

static inline uint64_t load64_le(const uint8_t *p) {
    return ((uint64_t)p[0])       | ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

#define SIPROUND()           \
    do {                     \
        v0 += v1;            \
        v1 = rotl64(v1, 13); \
        v1 ^= v0;            \
        v0 = rotl64(v0, 32); \
        v2 += v3;            \
        v3 = rotl64(v3, 16); \
        v3 ^= v2;            \
        v0 += v3;            \
        v3 = rotl64(v3, 21); \
        v3 ^= v0;            \
        v2 += v1;            \
        v1 = rotl64(v1, 17); \
        v1 ^= v2;            \
        v2 = rotl64(v2, 32); \
    } while (0)

uint64_t hw_id_siphash24(uint64_t k0, uint64_t k1, const uint8_t *data, size_t len) {
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;

    uint64_t b = ((uint64_t)len & 0xffULL) << 56;
    const uint8_t *end = data + (len & ~(size_t)7U);

    for (; data != end; data += 8) {
        uint64_t m = load64_le(data);
        v3 ^= m;
        SIPROUND();
        SIPROUND();
        v0 ^= m;
    }

    switch (len & 7U) {
        case 7: b |= ((uint64_t)data[6]) << 48; /* fallthrough */
        case 6: b |= ((uint64_t)data[5]) << 40; /* fallthrough */
        case 5: b |= ((uint64_t)data[4]) << 32; /* fallthrough */
        case 4: b |= ((uint64_t)data[3]) << 24; /* fallthrough */
        case 3: b |= ((uint64_t)data[2]) << 16; /* fallthrough */
        case 2: b |= ((uint64_t)data[1]) << 8;  /* fallthrough */
        case 1: b |= ((uint64_t)data[0]);       break;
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

/* Fast specialized keyed hashes for fixed 64-bit / 128-bit keys (zero aliasing) */
static inline uint64_t hash_u64(uint64_t k0, uint64_t k1, uint64_t x) {
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;

    v3 ^= x;
    SIPROUND();
    SIPROUND();
    v0 ^= x;

    uint64_t b = 8ULL << 56;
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

static inline uint64_t hash_task_key(uint64_t k0, uint64_t k1, uint32_t pid, uint64_t start_ns) {
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;

    v3 ^= start_ns;
    SIPROUND();
    SIPROUND();
    v0 ^= start_ns;

    uint64_t b = (12ULL << 56) | (uint64_t)pid;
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

/* =========================================================================
 * Helper Utilities
 * ========================================================================= */

static inline void store64_le(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
    p[4] = (uint8_t)((v >> 32) & 0xffU);
    p[5] = (uint8_t)((v >> 40) & 0xffU);
    p[6] = (uint8_t)((v >> 48) & 0xffU);
    p[7] = (uint8_t)((v >> 56) & 0xffU);
}

static inline void store32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static inline void store16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
}

static inline hw_id_verdict_t make_verdict(uint8_t action,
                                           uint32_t reason,
                                           uint8_t prov_tier,
                                           uint8_t fast_path,
                                           uint32_t eff_taint,
                                           uint32_t sock_epoch,
                                           uint64_t task_epoch,
                                           uint64_t lineage_hash) {
    hw_id_verdict_t v;
    v.action = action;
    v.provenance_tier = prov_tier;
    v.fast_path = fast_path;
    v.reserved = 0;
    v.reason = reason;
    v.effective_taint = eff_taint;
    v.sock_gen_epoch = sock_epoch;
    v.task_gen_epoch = task_epoch;
    v.lineage_hash = lineage_hash;
    return v;
}

static uint64_t compute_lineage_hash(const hw_id_engine_t *eng,
                                     uint64_t parent_hash,
                                     uint32_t dev,
                                     uint64_t ino,
                                     const uint8_t sha16[16],
                                     uint8_t prov_tier,
                                     uint64_t script_hash) {
    uint8_t buf[48];
    store64_le(buf + 0, parent_hash);
    store64_le(buf + 8, ino);
    store32_le(buf + 16, dev);
    buf[20] = prov_tier;
    buf[21] = 0;
    buf[22] = 0;
    buf[23] = 0;
    memcpy(buf + 24, sha16, 16);
    store64_le(buf + 40, script_hash);
    return hw_id_siphash24(eng->key_lo, eng->key_hi, buf, sizeof(buf));
}

static void normalize_ip(uint16_t family, const uint8_t *ip, uint8_t out[16]) {
    memset(out, 0, 16);
    if (!ip) return;
    if (family == HW_AF_INET) {
        memcpy(out, ip, 4);
    } else if (family == HW_AF_INET6) {
        memcpy(out, ip, 16);
    }
}

static int ip_is_wildcard(uint16_t family, const uint8_t *ip) {
    if (!ip) return 1;
    size_t n = (family == HW_AF_INET) ? 4U : 16U;
    for (size_t i = 0; i < n; ++i) {
        if (ip[i] != 0U) return 0;
    }
    return 1;
}

static uint8_t ip_is_loopback(uint16_t family, const uint8_t *ip, uint8_t hint) {
    if (!ip) return hint ? 1U : 0U;
    if (family == HW_AF_INET) {
        return (ip[0] == 127U) ? 1U : 0U;
    }
    if (family == HW_AF_INET6) {
        /* ::1 */
        int all_zero_prefix = 1;
        for (int i = 0; i < 15; ++i) {
            if (ip[i] != 0U) {
                all_zero_prefix = 0;
                break;
            }
        }
        if (all_zero_prefix && ip[15] == 1U) return 1U;
        /* ::ffff:127.0.0.0/104 */
        int is_v4mapped = 1;
        for (int i = 0; i < 10; ++i) {
            if (ip[i] != 0U) {
                is_v4mapped = 0;
                break;
            }
        }
        if (is_v4mapped && ip[10] == 0xffU && ip[11] == 0xffU && ip[12] == 127U) {
            return 1U;
        }
        return 0U;
    }
    return hint ? 1U : 0U;
}

static uint32_t exec_flags_to_taint(uint8_t prov_tier, uint32_t exec_flags) {
    uint32_t t = 0U;
    if (prov_tier >= HW_PROV_TIER3_UNPACKAGED_OR_DOWNLOAD) {
        t |= HW_TAINT_UNPACKAGED;
    }
    if (exec_flags & HW_EXEC_FLAG_MEMFD) {
        t |= HW_TAINT_MEMFD;
    }
    if (exec_flags & HW_EXEC_FLAG_DELETED_EXE) {
        t |= HW_TAINT_DELETED_EXE;
    }
    if (exec_flags & HW_EXEC_FLAG_DOWNLOADS_PATH) {
        t |= HW_TAINT_DOWNLOADS;
    }
    if (exec_flags & HW_EXEC_FLAG_TMP_OR_SHM_PATH) {
        t |= HW_TAINT_DOWNLOADS | HW_TAINT_UNPACKAGED;
    }
    if (exec_flags & HW_EXEC_FLAG_LD_PRELOAD) {
        t |= HW_TAINT_LD_PRELOAD;
    }
    if (exec_flags & HW_EXEC_FLAG_ENV_INJECT) {
        t |= HW_TAINT_ENV_INJECT;
    }
    if (exec_flags & (HW_EXEC_FLAG_SCRIPT_INLINE_STDIN | HW_EXEC_FLAG_SCRIPT_UNVERIFIED)) {
        t |= HW_TAINT_UNVERIFIED_SCRIPT;
    }
    if (exec_flags & HW_EXEC_FLAG_STDIN_IS_SOCK) {
        t |= HW_TAINT_STDIN_IS_SOCK;
    }
    if (exec_flags & HW_EXEC_FLAG_ANON_EXEC_MMAP) {
        t |= HW_TAINT_ANON_EXEC_MMAP;
    }
    return t;
}

static uint32_t reason_for_taint(uint32_t eff_taint, uint32_t own_taint, uint32_t anc_taint) {
    /* If current binary itself is clean, attribute lineage laundering explicitly */
    if ((own_taint & HW_TAINT_FASTPATH_DISQUALIFY) == 0U &&
        (anc_taint & HW_TAINT_FASTPATH_DISQUALIFY) != 0U) {
        return HW_ID_REASON_LINEAGE_TAINTED;
    }
    if (eff_taint & HW_TAINT_BPF_TAMPER)           return HW_ID_REASON_TAINT_BPF_TAMPER;
    if (eff_taint & HW_TAINT_SCM_RIGHTS_UNTRUSTED) return HW_ID_REASON_SCM_RIGHTS_UNTRUSTED;
    if (eff_taint & HW_TAINT_PRIV_ESC)             return HW_ID_REASON_TAINT_PRIV_ESC;
    if (eff_taint & HW_TAINT_STDIN_IS_SOCK)        return HW_ID_REASON_TAINT_STDIN_IS_SOCK;
    if (eff_taint & HW_TAINT_ANON_EXEC_MMAP)       return HW_ID_REASON_TAINT_ANON_EXEC_MMAP;
    if (eff_taint & HW_TAINT_MEMFD)                return HW_ID_REASON_TAINT_MEMFD;
    if (eff_taint & HW_TAINT_DELETED_EXE)          return HW_ID_REASON_TAINT_DELETED_EXE;
    if (eff_taint & HW_TAINT_PTRACE)               return HW_ID_REASON_TAINT_PTRACE;
    if (eff_taint & HW_TAINT_LD_PRELOAD)           return HW_ID_REASON_TAINT_LD_PRELOAD;
    if (eff_taint & HW_TAINT_ENV_INJECT)           return HW_ID_REASON_TAINT_ENV_INJECT;
    if (eff_taint & HW_TAINT_UNVERIFIED_SCRIPT)    return HW_ID_REASON_TAINT_UNVERIFIED_SCRIPT;
    if (eff_taint & HW_TAINT_DOWNLOADS)            return HW_ID_REASON_TAINT_DOWNLOADS;
    if (eff_taint & HW_TAINT_RAW_SOCK)             return HW_ID_REASON_TAINT_RAW_SOCK;
    if (eff_taint & HW_TAINT_UNPACKAGED)           return HW_ID_REASON_TAINT_UNPACKAGED;
    return HW_ID_REASON_LINEAGE_TAINTED;
}

/* =========================================================================
 * Fixed-Slab O(1) 4-Way Set-Associative Table Lookups
 * ========================================================================= */

static inline hw_task_entry_t *find_task(hw_id_engine_t *eng, uint32_t pid, uint64_t start_ns) {
    uint64_t h = hash_task_key(eng->key_lo, eng->key_hi, pid, start_ns);
    uint32_t base = (uint32_t)(h & (HW_ID_TASK_BUCKETS - 1U)) * HW_ID_TASK_WAYS;
    hw_task_entry_t *slot = &eng->tasks[base];
    for (uint32_t w = 0; w < HW_ID_TASK_WAYS; ++w) {
        if (slot[w].in_use && slot[w].pid == pid && slot[w].start_time_ns == start_ns) {
            return &slot[w];
        }
    }
    return NULL;
}

static inline const hw_task_entry_t *find_task_const(const hw_id_engine_t *eng,
                                                     uint32_t pid,
                                                     uint64_t start_ns) {
    uint64_t h = hash_task_key(eng->key_lo, eng->key_hi, pid, start_ns);
    uint32_t base = (uint32_t)(h & (HW_ID_TASK_BUCKETS - 1U)) * HW_ID_TASK_WAYS;
    const hw_task_entry_t *slot = &eng->tasks[base];
    for (uint32_t w = 0; w < HW_ID_TASK_WAYS; ++w) {
        if (slot[w].in_use && slot[w].pid == pid && slot[w].start_time_ns == start_ns) {
            return &slot[w];
        }
    }
    return NULL;
}

static hw_task_entry_t *alloc_task(hw_id_engine_t *eng, uint32_t pid, uint64_t start_ns) {
    uint64_t h = hash_task_key(eng->key_lo, eng->key_hi, pid, start_ns);
    uint32_t base = (uint32_t)(h & (HW_ID_TASK_BUCKETS - 1U)) * HW_ID_TASK_WAYS;
    hw_task_entry_t *slot = &eng->tasks[base];

    hw_task_entry_t *empty = NULL;
    hw_task_entry_t *oldest = NULL;
    for (uint32_t w = 0; w < HW_ID_TASK_WAYS; ++w) {
        if (slot[w].in_use && slot[w].pid == pid && slot[w].start_time_ns == start_ns) {
            return &slot[w];
        }
        if (!slot[w].in_use && !empty) {
            empty = &slot[w];
        }
        if (slot[w].in_use && !(slot[w].task_flags & HW_TASK_FLAG_HEARTHD)) {
            if (!oldest || slot[w].last_seen_seq < oldest->last_seen_seq) {
                oldest = &slot[w];
            }
        }
    }
    if (empty) {
        memset(empty, 0, sizeof(*empty));
        empty->in_use = 1U;
        eng->stats.tasks_active++;
        return empty;
    }
    if (oldest) {
        memset(oldest, 0, sizeof(*oldest));
        oldest->in_use = 1U;
        return oldest;
    }
    return NULL;
}

static inline hw_sock_identity_t *find_sock(hw_id_engine_t *eng, uint64_t cookie) {
    if (cookie == 0ULL) return NULL;
    uint64_t h = hash_u64(eng->key_lo, eng->key_hi, cookie);
    uint32_t base = (uint32_t)(h & (HW_ID_SOCK_BUCKETS - 1U)) * HW_ID_SOCK_WAYS;
    hw_sock_identity_t *slot = &eng->sockets[base];
    for (uint32_t w = 0; w < HW_ID_SOCK_WAYS; ++w) {
        if (slot[w].sock_cookie == cookie && (slot[w].flags & HW_SK_FLAG_VALID)) {
            return &slot[w];
        }
    }
    return NULL;
}

static inline const hw_sock_identity_t *find_sock_const(const hw_id_engine_t *eng,
                                                        uint64_t cookie) {
    if (cookie == 0ULL) return NULL;
    uint64_t h = hash_u64(eng->key_lo, eng->key_hi, cookie);
    uint32_t base = (uint32_t)(h & (HW_ID_SOCK_BUCKETS - 1U)) * HW_ID_SOCK_WAYS;
    const hw_sock_identity_t *slot = &eng->sockets[base];
    for (uint32_t w = 0; w < HW_ID_SOCK_WAYS; ++w) {
        if (slot[w].sock_cookie == cookie && (slot[w].flags & HW_SK_FLAG_VALID)) {
            return &slot[w];
        }
    }
    return NULL;
}

static hw_sock_identity_t *alloc_sock(hw_id_engine_t *eng, uint64_t cookie) {
    if (cookie == 0ULL) return NULL;
    uint64_t h = hash_u64(eng->key_lo, eng->key_hi, cookie);
    uint32_t base = (uint32_t)(h & (HW_ID_SOCK_BUCKETS - 1U)) * HW_ID_SOCK_WAYS;
    hw_sock_identity_t *slot = &eng->sockets[base];

    hw_sock_identity_t *empty = NULL;
    hw_sock_identity_t *revoked = NULL;
    for (uint32_t w = 0; w < HW_ID_SOCK_WAYS; ++w) {
        if (slot[w].sock_cookie == cookie && (slot[w].flags & HW_SK_FLAG_VALID)) {
            return &slot[w];
        }
        if (!(slot[w].flags & HW_SK_FLAG_VALID) && !empty) {
            empty = &slot[w];
        } else if ((slot[w].flags & HW_SK_FLAG_REVOKED) && !revoked) {
            revoked = &slot[w];
        }
    }
    if (empty) {
        memset(empty, 0, sizeof(*empty));
        eng->stats.sockets_active++;
        return empty;
    }
    if (revoked) {
        memset(revoked, 0, sizeof(*revoked));
        return revoked;
    }
    return NULL;
}

static uint64_t hash_port_key(const hw_id_engine_t *eng,
                              uint16_t family,
                              uint16_t protocol,
                              uint16_t local_port,
                              const uint8_t ip_norm[16]) {
    uint8_t buf[24];
    store16_le(buf + 0, family);
    store16_le(buf + 2, protocol);
    store16_le(buf + 4, local_port);
    store16_le(buf + 6, 0U);
    memcpy(buf + 8, ip_norm, 16);
    return hw_id_siphash24(eng->key_lo, eng->key_hi, buf, sizeof(buf));
}

static hw_port_bind_entry_t *find_port(hw_id_engine_t *eng,
                                       uint16_t family,
                                       uint16_t protocol,
                                       uint16_t local_port,
                                       const uint8_t ip_norm[16],
                                       uint64_t *hash_out) {
    uint64_t h = hash_port_key(eng, family, protocol, local_port, ip_norm);
    if (hash_out) *hash_out = h;
    uint32_t base = (uint32_t)(h & (HW_ID_PORT_BUCKETS - 1U)) * HW_ID_PORT_WAYS;
    hw_port_bind_entry_t *slot = &eng->ports[base];
    for (uint32_t w = 0; w < HW_ID_PORT_WAYS; ++w) {
        if (slot[w].in_use && slot[w].bind_key_hash == h &&
            slot[w].family == family && slot[w].protocol == protocol &&
            slot[w].local_port == local_port) {
            return &slot[w];
        }
    }
    return NULL;
}

static hw_port_bind_entry_t *alloc_port(hw_id_engine_t *eng, uint64_t h) {
    uint32_t base = (uint32_t)(h & (HW_ID_PORT_BUCKETS - 1U)) * HW_ID_PORT_WAYS;
    hw_port_bind_entry_t *slot = &eng->ports[base];
    for (uint32_t w = 0; w < HW_ID_PORT_WAYS; ++w) {
        if (!slot[w].in_use) {
            memset(&slot[w], 0, sizeof(slot[w]));
            slot[w].in_use = 1U;
            slot[w].bind_key_hash = h;
            eng->stats.ports_bound++;
            return &slot[w];
        }
    }
    return NULL;
}

static uint64_t hash_cv_flow(const hw_id_engine_t *eng,
                             uint16_t family,
                             uint16_t proto,
                             const uint8_t src_norm[16],
                             const uint8_t dst_norm[16],
                             uint16_t sport,
                             uint16_t dport) {
    uint8_t buf[40];
    store16_le(buf + 0, family);
    store16_le(buf + 2, proto);
    store16_le(buf + 4, sport);
    store16_le(buf + 6, dport);
    memcpy(buf + 8, src_norm, 16);
    memcpy(buf + 24, dst_norm, 16);
    return hw_id_siphash24(eng->key_lo, eng->key_hi, buf, sizeof(buf));
}

static hw_cv_flow_entry_t *find_or_alloc_cv_flow(hw_id_engine_t *eng,
                                                 uint16_t family,
                                                 uint16_t proto,
                                                 const uint8_t src_norm[16],
                                                 const uint8_t dst_norm[16],
                                                 uint16_t sport,
                                                 uint16_t dport,
                                                 uint8_t is_loopback) {
    uint64_t h = hash_cv_flow(eng, family, proto, src_norm, dst_norm, sport, dport);
    uint32_t base = (uint32_t)(h & (HW_ID_CV_BUCKETS - 1U)) * HW_ID_CV_WAYS;
    hw_cv_flow_entry_t *slot = &eng->cv_flows[base];

    hw_cv_flow_entry_t *empty = NULL;
    hw_cv_flow_entry_t *oldest_lo = NULL;
    hw_cv_flow_entry_t *oldest_matched = NULL;
    hw_cv_flow_entry_t *oldest_nonghost = NULL;
    hw_cv_flow_entry_t *oldest_any = NULL;

    for (uint32_t w = 0; w < HW_ID_CV_WAYS; ++w) {
        if ((slot[w].flags & HW_CV_IN_USE) && slot[w].flow_hash == h &&
            slot[w].family == family && slot[w].proto == proto &&
            slot[w].sport == sport && slot[w].dport == dport) {
            return &slot[w];
        }
        if (!(slot[w].flags & HW_CV_IN_USE) && !empty) {
            empty = &slot[w];
        } else if (slot[w].flags & HW_CV_IN_USE) {
            int entry_lo = (slot[w].flags & HW_CV_IS_LOOPBACK) != 0U;
            int matched = ((slot[w].flags & (HW_CV_SEEN_XDP | HW_CV_SEEN_LSM)) ==
                           (HW_CV_SEEN_XDP | HW_CV_SEEN_LSM));
            int is_anomaly = !entry_lo && !matched;
            if (entry_lo && (!oldest_lo || slot[w].last_seen_ns < oldest_lo->last_seen_ns)) {
                oldest_lo = &slot[w];
            }
            if (matched && (!oldest_matched || slot[w].last_seen_ns < oldest_matched->last_seen_ns)) {
                oldest_matched = &slot[w];
            }
            if (!is_anomaly && (!oldest_nonghost || slot[w].last_seen_ns < oldest_nonghost->last_seen_ns)) {
                oldest_nonghost = &slot[w];
            }
            if (!oldest_any || slot[w].last_seen_ns < oldest_any->last_seen_ns) {
                oldest_any = &slot[w];
            }
        }
    }

    /* Loopback flows MUST NEVER evict active non-loopback anomaly (ghost/unseen) slots */
    hw_cv_flow_entry_t *chosen = empty ? empty
                               : (oldest_lo ? oldest_lo
                               : (oldest_matched ? oldest_matched
                               : (oldest_nonghost ? oldest_nonghost
                               : (is_loopback ? NULL : oldest_any))));
    if (!chosen) return NULL;
    memset(chosen, 0, sizeof(*chosen));
    chosen->flow_hash = h;
    chosen->family = family;
    chosen->proto = proto;
    chosen->sport = sport;
    chosen->dport = dport;
    chosen->flags = HW_CV_IN_USE;
    return chosen;
}

static int task_matches_hearthd(const hw_id_engine_t *eng, const hw_task_entry_t *t) {
    if (!eng || !t || !eng->hearthd.configured) return 0;
    if (t->pid != eng->hearthd.pid) return 0;
    if (t->start_time_ns != eng->hearthd.start_time_ns) return 0;
    if (t->uid != eng->hearthd.uid) return 0;
    if (t->dev != eng->hearthd.dev) return 0;
    if (t->ino != eng->hearthd.ino) return 0;
    if (memcmp(t->binary_sha256_prefix, eng->hearthd.sha256_prefix, 16) != 0) return 0;
    if (t->provenance_tier != HW_PROV_TIER0_DISTRO_VERIFIED) return 0;
    if ((t->task_flags & HW_TASK_FLAG_SENS_SPLICE) != 0U) return 0;
    /* A ptrace-injected or tainted hearthd immediately loses privileges! */
    if (((t->taint_mask | t->ancestor_taint) & HW_TAINT_FASTPATH_DISQUALIFY) != 0U) return 0;
    return 1;
}

/* =========================================================================
 * Lifecycle & Introspection
 * ========================================================================= */

hw_id_engine_t *hw_id_engine_create(uint64_t seed_lo, uint64_t seed_hi) {
    hw_id_engine_t *eng = (hw_id_engine_t *)calloc(1U, sizeof(hw_id_engine_t));
    if (!eng) return NULL;
    eng->key_lo = (seed_lo != 0ULL) ? seed_lo : 0x485749445f4b30ULL;
    eng->key_hi = (seed_hi != 0ULL) ? seed_hi : 0x485749445f4b31ULL;
    eng->global_policy_epoch = 1U;
    eng->seq_clock = 1ULL;
    eng->stats.slab_bytes = sizeof(hw_id_engine_t);
    return eng;
}

void hw_id_engine_destroy(hw_id_engine_t *eng) {
    free(eng);
}

void hw_id_engine_stats(const hw_id_engine_t *eng, hw_id_stats_t *out) {
    if (!eng || !out) return;
    *out = eng->stats;
    out->slab_bytes = sizeof(hw_id_engine_t);
}

size_t hw_id_engine_slab_bytes(void) {
    return sizeof(hw_id_engine_t);
}

size_t hw_id_sock_identity_bytes(void) {
    return sizeof(hw_sock_identity_t);
}

void hw_id_bump_policy_epoch(hw_id_engine_t *eng) {
    if (!eng) return;
    eng->global_policy_epoch++;
    if (eng->global_policy_epoch == 0U) eng->global_policy_epoch = 1U;
}

int hw_id_set_hearthd_identity(hw_id_engine_t *eng,
                               uint32_t pid,
                               uint64_t start_time_ns,
                               uint32_t uid,
                               uint32_t dev,
                               uint64_t ino,
                               const uint8_t sha256_prefix[16]) {
    if (!eng || !sha256_prefix) return -1;
    eng->hearthd.pid = pid;
    eng->hearthd.start_time_ns = start_time_ns;
    eng->hearthd.uid = uid;
    eng->hearthd.dev = dev;
    eng->hearthd.ino = ino;
    memcpy(eng->hearthd.sha256_prefix, sha256_prefix, 16);
    eng->hearthd.configured = 1U;

    hw_task_entry_t *t = find_task(eng, pid, start_time_ns);
    if (t) {
        t->task_flags |= HW_TASK_FLAG_HEARTHD;
    }
    return 0;
}

int hw_id_get_sock_identity(const hw_id_engine_t *eng,
                            uint64_t sock_cookie,
                            hw_sock_identity_t *out) {
    if (!eng || !out) return -1;
    const hw_sock_identity_t *s = find_sock_const(eng, sock_cookie);
    if (!s) return -1;
    *out = *s;
    return 0;
}

int hw_id_get_task_state(const hw_id_engine_t *eng,
                         uint32_t pid,
                         uint64_t start_time_ns,
                         uint64_t *lineage_hash_out,
                         uint64_t *gen_epoch_out,
                         uint32_t *taint_mask_out,
                         uint32_t *ancestor_taint_out) {
    if (!eng) return -1;
    const hw_task_entry_t *t = find_task_const(eng, pid, start_time_ns);
    if (!t) return -1;
    if (lineage_hash_out)   *lineage_hash_out   = t->lineage_hash;
    if (gen_epoch_out)      *gen_epoch_out      = t->gen_epoch;
    if (taint_mask_out)     *taint_mask_out     = t->taint_mask;
    if (ancestor_taint_out) *ancestor_taint_out = t->ancestor_taint;
    return 0;
}

/* =========================================================================
 * Interpreter & Environment Integrity Classifier
 * ========================================================================= */

static int str_eq_ci(const char *a, const char *b) {
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

static int str_starts_with(const char *s, const char *prefix) {
    while (*prefix) {
        if (*s != *prefix) return 0;
        s++;
        prefix++;
    }
    return 1;
}

static int str_contains(const char *hay, const char *needle) {
    return (hay && needle && strstr(hay, needle) != NULL) ? 1 : 0;
}

static int is_interpreter_basename(const char *base) {
    if (!base || !*base) return 0;
    if (strcmp(base, "bash") == 0 || strcmp(base, "sh") == 0 ||
        strcmp(base, "dash") == 0 || strcmp(base, "zsh") == 0 ||
        strcmp(base, "ksh") == 0  || strcmp(base, "ash") == 0 ||
        strcmp(base, "node") == 0 || strcmp(base, "nodejs") == 0 ||
        strcmp(base, "perl") == 0 || strcmp(base, "ruby") == 0 ||
        strcmp(base, "php") == 0  || strcmp(base, "lua") == 0 ||
        strcmp(base, "awk") == 0  || strcmp(base, "gawk") == 0 ||
        strcmp(base, "python") == 0 || strcmp(base, "python3") == 0 ||
        strcmp(base, "python2") == 0) {
        return 1;
    }
    if (str_starts_with(base, "python3.") || str_starts_with(base, "python2.") ||
        str_starts_with(base, "perl5.")   || str_starts_with(base, "ruby") ||
        str_starts_with(base, "php7")     || str_starts_with(base, "php8")) {
        return 1;
    }
    return 0;
}

static int str_starts_with_ci(const char *s, const char *prefix) {
    while (*prefix) {
        if (tolower((unsigned char)*s) != tolower((unsigned char)*prefix)) return 0;
        s++;
        prefix++;
    }
    return 1;
}

static const char *skip_extra_leading_slashes(const char *s) {
    if (!s) return s;
    while (s[0] == '/' && s[1] == '/') {
        s++;
    }
    return s;
}

static int is_proc_pid_fd_path(const char *s) {
    if (!s || !str_starts_with(s, "/proc/")) return 0;
    const char *p = s + 6;
    if (str_starts_with(p, "self/fd/") || str_starts_with(p, "thread-self/fd/")) {
        return 1;
    }
    if (!isdigit((unsigned char)*p)) return 0;
    while (isdigit((unsigned char)*p)) p++;
    return str_starts_with(p, "/fd/");
}

static int is_tmp_or_shm_path(const char *s) {
    if (!s) return 0;
    const char *norm = skip_extra_leading_slashes(s);
    return (str_starts_with(norm, "/tmp/") ||
            str_starts_with(norm, "/var/tmp/") ||
            str_starts_with(norm, "/dev/shm/") ||
            str_starts_with(norm, "/run/shm/") ||
            str_starts_with(norm, "/var/run/shm/"));
}

uint32_t hw_id_classify_interpreter_env(const char *binary_name,
                                        const char *script_arg_or_path,
                                        const char *env_vars_csv) {
    uint32_t flags = HW_EXEC_FLAG_NONE;

    if (binary_name && *binary_name) {
        if (str_contains(binary_name, "memfd:")) {
            flags |= HW_EXEC_FLAG_MEMFD;
        }
        if (str_contains(binary_name, " (deleted)")) {
            flags |= HW_EXEC_FLAG_DELETED_EXE;
        }
        if (str_contains(binary_name, "/Downloads/") || str_starts_with(binary_name, "~/Downloads")) {
            flags |= HW_EXEC_FLAG_DOWNLOADS_PATH;
        }
        if (is_tmp_or_shm_path(binary_name)) {
            flags |= HW_EXEC_FLAG_TMP_OR_SHM_PATH;
        }
        const char *slash = strrchr(binary_name, '/');
        const char *base = slash ? (slash + 1) : binary_name;
        if (is_interpreter_basename(base)) {
            flags |= HW_EXEC_FLAG_INTERPRETER;
        }
    }

    if (env_vars_csv && *env_vars_csv) {
        const char *p = env_vars_csv;
        while (*p) {
            while (*p == ',' || *p == ';' || *p == ' ' || *p == '\t') p++;
            if (!*p) break;
            const char *start = p;
            while (*p && *p != ',' && *p != ';' && *p != ' ' && *p != '\t' && *p != '=') p++;
            size_t klen = (size_t)(p - start);
            char key[64];
            if (klen > 0U && klen < sizeof(key)) {
                memcpy(key, start, klen);
                key[klen] = '\0';
                if (str_eq_ci(key, "LD_PRELOAD") ||
                    str_eq_ci(key, "LD_AUDIT") ||
                    str_eq_ci(key, "LD_LIBRARY_PATH") ||
                    str_eq_ci(key, "LD_DYNAMIC_WEAK")) {
                    flags |= HW_EXEC_FLAG_LD_PRELOAD;
                } else if (str_eq_ci(key, "PYTHONPATH") ||
                           str_eq_ci(key, "PYTHONSTARTUP") ||
                           str_eq_ci(key, "PYTHONUSERBASE") ||
                           str_eq_ci(key, "PYTHONINSPECT") ||
                           str_eq_ci(key, "PYTHONHOME") ||
                           str_eq_ci(key, "NODE_OPTIONS") ||
                           str_eq_ci(key, "NODE_PATH") ||
                           str_eq_ci(key, "NODE_EXTRA_CA_CERTS") ||
                           str_eq_ci(key, "BASH_ENV") ||
                           str_eq_ci(key, "PROMPT_COMMAND") ||
                           str_eq_ci(key, "ZDOTDIR") ||
                           str_eq_ci(key, "ENV") ||
                           str_eq_ci(key, "GCONV_PATH") ||
                           str_eq_ci(key, "GETCONF_DIR") ||
                           str_eq_ci(key, "PERL5OPT") ||
                           str_eq_ci(key, "PERL5LIB") ||
                           str_eq_ci(key, "PERL5DB") ||
                           str_eq_ci(key, "PERL5DB_CMD") ||
                           str_eq_ci(key, "RUBYOPT") ||
                           str_eq_ci(key, "RUBYLIB") ||
                           str_eq_ci(key, "RUBY_DEBUG_OPEN") ||
                           str_eq_ci(key, "PHP_INI_SCAN_DIR") ||
                           str_eq_ci(key, "AUTO_PREPEND_FILE") ||
                           str_eq_ci(key, "LUA_INIT") ||
                           str_eq_ci(key, "LUA_INIT_5_3") ||
                           str_eq_ci(key, "LUA_INIT_5_4") ||
                           str_eq_ci(key, "AWKPATH") ||
                           str_starts_with_ci(key, "BASH_FUNC_")) {
                    flags |= HW_EXEC_FLAG_ENV_INJECT;
                }
            }
            /* Skip =value if present */
            while (*p && *p != ',' && *p != ';' && *p != ' ' && *p != '\t') p++;
        }
    }

    if (script_arg_or_path && *script_arg_or_path) {
        const char *snorm = skip_extra_leading_slashes(script_arg_or_path);
        if (strcmp(snorm, "-c") == 0 ||
            strcmp(snorm, "-e") == 0 ||
            strcmp(snorm, "-r") == 0 ||
            strcmp(snorm, "-") == 0  ||
            str_starts_with(snorm, "-c") ||
            str_starts_with(snorm, "-e") ||
            str_starts_with(snorm, "-r") ||
            str_starts_with(snorm, "--eval") ||
            str_starts_with(snorm, "--command") ||
            strcmp(snorm, "/dev/stdin") == 0 ||
            str_starts_with(snorm, "/dev/fd/") ||
            is_proc_pid_fd_path(snorm)) {
            flags |= HW_EXEC_FLAG_SCRIPT_INLINE_STDIN;
        } else if (str_contains(snorm, "/Downloads/") ||
                   str_starts_with(snorm, "~/Downloads")) {
            flags |= HW_EXEC_FLAG_SCRIPT_UNVERIFIED | HW_EXEC_FLAG_DOWNLOADS_PATH;
        } else if (is_tmp_or_shm_path(snorm) ||
                   str_contains(snorm, "memfd:")) {
            flags |= HW_EXEC_FLAG_SCRIPT_UNVERIFIED | HW_EXEC_FLAG_TMP_OR_SHM_PATH;
        }
    }

    return flags;
}

/* =========================================================================
 * Process Lineage: Register, Fork, Exec, Exit & Post-Connect Events (H3)
 * ========================================================================= */

int hw_id_register_task(hw_id_engine_t *eng, const hw_exec_info_t *info) {
    if (!eng || !info) return -1;
    hw_task_entry_t *t = alloc_task(eng, info->pid, info->start_time_ns);
    if (!t) return -1;

    t->pid = info->pid;
    t->start_time_ns = info->start_time_ns;
    t->uid = info->uid;
    t->euid = info->euid;
    t->cgroup_id = info->cgroup_id;
    t->dev = info->dev;
    t->ino = info->ino;
    memcpy(t->binary_sha256_prefix, info->binary_sha256_prefix, 16);
    t->interpreter_script_hash = info->interpreter_script_hash;
    t->daemon_caps = info->daemon_caps;
    t->provenance_tier = info->provenance_tier;
    t->cap_class = info->cap_class;
    t->prov_family_id = info->prov_family_id;
    t->is_interpreter = (info->exec_flags & HW_EXEC_FLAG_INTERPRETER) ? 1U : 0U;
    t->taint_mask = exec_flags_to_taint(info->provenance_tier, info->exec_flags);
    t->ancestor_taint = 0U;
    t->parent_lineage_hash = 0ULL;
    t->lineage_hash = compute_lineage_hash(eng, 0ULL, t->dev, t->ino,
                                           t->binary_sha256_prefix,
                                           t->provenance_tier,
                                           t->interpreter_script_hash);
    t->gen_epoch = 1ULL;
    t->exec_depth = 0U;
    t->last_seen_seq = ++eng->seq_clock;
    t->task_flags = task_matches_hearthd(eng, t) ? HW_TASK_FLAG_HEARTHD : 0U;
    return 0;
}

int hw_id_on_fork(hw_id_engine_t *eng,
                  uint32_t parent_pid,
                  uint64_t parent_start_ns,
                  uint32_t child_pid,
                  uint64_t child_start_ns) {
    if (!eng) return -1;
    hw_task_entry_t *parent = find_task(eng, parent_pid, parent_start_ns);
    if (!parent) return -1;

    /* Copy parent metadata BEFORE alloc_task in case parent & child collide in same bucket */
    hw_task_entry_t pcopy = *parent;

    hw_task_entry_t *child = alloc_task(eng, child_pid, child_start_ns);
    if (!child) return -1;

    *child = pcopy;
    child->in_use = 1U;
    child->pid = child_pid;
    child->start_time_ns = child_start_ns;
    child->ppid = parent_pid;
    child->parent_start_ns = parent_start_ns;
    /* Monotonic ancestor taint inheritance */
    child->ancestor_taint = pcopy.ancestor_taint | pcopy.taint_mask;
    child->taint_mask = pcopy.taint_mask;
    child->parent_lineage_hash = pcopy.lineage_hash;
    child->lineage_hash = pcopy.lineage_hash;
    child->gen_epoch = 1ULL;
    child->last_seen_seq = ++eng->seq_clock;
    /* Pinned hearthd is exact PID+start_ns only; preserve sensitive-splice taint monotonically */
    child->task_flags = (uint8_t)(pcopy.task_flags & HW_TASK_FLAG_SENS_SPLICE);
    return 0;
}

int hw_id_on_exec(hw_id_engine_t *eng, const hw_exec_info_t *info) {
    if (!eng || !info) return -1;
    hw_task_entry_t *t = find_task(eng, info->pid, info->start_time_ns);
    if (!t) {
        return hw_id_register_task(eng, info);
    }

    /* Strictly monotonic lineage laundering immunity across arbitrary exec hops! */
    uint32_t prev_effective = t->ancestor_taint | t->taint_mask;
    uint64_t prev_lineage   = t->lineage_hash;
    uint32_t prev_uid       = t->uid;
    uint8_t  prev_sens      = (uint8_t)(t->task_flags & HW_TASK_FLAG_SENS_SPLICE);

    t->ancestor_taint = prev_effective;
    t->parent_lineage_hash = prev_lineage;

    t->uid = info->uid;
    t->euid = info->euid;
    t->cgroup_id = info->cgroup_id;
    t->dev = info->dev;
    t->ino = info->ino;
    memcpy(t->binary_sha256_prefix, info->binary_sha256_prefix, 16);
    t->interpreter_script_hash = info->interpreter_script_hash;
    t->daemon_caps = info->daemon_caps;
    t->provenance_tier = info->provenance_tier;
    t->cap_class = info->cap_class;
    t->prov_family_id = info->prov_family_id;
    t->is_interpreter = (info->exec_flags & HW_EXEC_FLAG_INTERPRETER) ? 1U : 0U;

    uint32_t new_taint = exec_flags_to_taint(info->provenance_tier, info->exec_flags);
    /* Non-Tier-0 privilege escalation via exec (uid > 0 -> uid/euid == 0) */
    if (prev_uid > 0U && (info->uid == 0U || info->euid == 0U) &&
        info->provenance_tier != HW_PROV_TIER0_DISTRO_VERIFIED) {
        new_taint |= HW_TAINT_PRIV_ESC;
    }
    t->taint_mask = new_taint;

    t->lineage_hash = compute_lineage_hash(eng, prev_lineage, t->dev, t->ino,
                                           t->binary_sha256_prefix,
                                           t->provenance_tier,
                                           t->interpreter_script_hash);
    t->gen_epoch++;
    if (t->gen_epoch == 0ULL) t->gen_epoch = 1ULL;
    t->exec_depth++;
    t->last_seen_seq = ++eng->seq_clock;
    t->task_flags = prev_sens | (task_matches_hearthd(eng, t) ? HW_TASK_FLAG_HEARTHD : 0U);
    return 0;
}

int hw_id_on_exit(hw_id_engine_t *eng, uint32_t pid, uint64_t start_time_ns) {
    if (!eng) return -1;
    hw_task_entry_t *t = find_task(eng, pid, start_time_ns);
    if (!t) return -1;
    t->in_use = 0U;
    t->task_flags = 0U;
    if (eng->stats.tasks_active > 0ULL) eng->stats.tasks_active--;
    return 0;
}

int hw_id_on_ptrace(hw_id_engine_t *eng,
                    uint32_t tracer_pid,
                    uint64_t tracer_start_ns,
                    uint32_t target_pid,
                    uint64_t target_start_ns) {
    (void)tracer_pid;
    (void)tracer_start_ns;
    if (!eng) return -1;
    hw_task_entry_t *target = find_task(eng, target_pid, target_start_ns);
    if (!target) return -1;
    target->taint_mask |= HW_TAINT_PTRACE;
    target->gen_epoch++;
    if (target->gen_epoch == 0ULL) target->gen_epoch = 1ULL;
    target->task_flags &= (uint8_t)~HW_TASK_FLAG_HEARTHD;
    return 0;
}

int hw_id_on_priv_esc(hw_id_engine_t *eng,
                      uint32_t pid,
                      uint64_t start_time_ns,
                      uint32_t new_uid,
                      uint32_t new_euid,
                      uint8_t via_verified_setuid_exec) {
    if (!eng) return -1;
    hw_task_entry_t *t = find_task(eng, pid, start_time_ns);
    if (!t) return -1;

    uint32_t eff = t->taint_mask | t->ancestor_taint;
    int clean_setuid = (via_verified_setuid_exec != 0U &&
                        t->provenance_tier == HW_PROV_TIER0_DISTRO_VERIFIED &&
                        (eff & HW_TAINT_FASTPATH_DISQUALIFY) == 0U);
    t->uid = new_uid;
    t->euid = new_euid;
    if (!clean_setuid) {
        t->taint_mask |= HW_TAINT_PRIV_ESC;
        t->task_flags &= (uint8_t)~HW_TASK_FLAG_HEARTHD;
    }
    t->gen_epoch++;
    if (t->gen_epoch == 0ULL) t->gen_epoch = 1ULL;
    return 0;
}

int hw_id_on_anon_exec_mmap(hw_id_engine_t *eng,
                            uint32_t pid,
                            uint64_t start_time_ns) {
    if (!eng) return -1;
    hw_task_entry_t *t = find_task(eng, pid, start_time_ns);
    if (!t) return -1;
    t->taint_mask |= HW_TAINT_ANON_EXEC_MMAP;
    t->gen_epoch++;
    if (t->gen_epoch == 0ULL) t->gen_epoch = 1ULL;
    t->task_flags &= (uint8_t)~HW_TASK_FLAG_HEARTHD;
    return 0;
}

int hw_id_on_taint_add(hw_id_engine_t *eng,
                       uint32_t pid,
                       uint64_t start_time_ns,
                       uint32_t taint_bits) {
    if (!eng) return -1;
    hw_task_entry_t *t = find_task(eng, pid, start_time_ns);
    if (!t) return -1;
    t->taint_mask |= (taint_bits & HW_TAINT_ALL_15);
    t->gen_epoch++;
    if (t->gen_epoch == 0ULL) t->gen_epoch = 1ULL;
    if ((taint_bits & HW_TAINT_FASTPATH_DISQUALIFY) != 0U) {
        t->task_flags &= (uint8_t)~HW_TASK_FLAG_HEARTHD;
    }
    return 0;
}

int hw_id_on_stdin_is_sock(hw_id_engine_t *eng,
                           uint32_t pid,
                           uint64_t start_time_ns,
                           uint64_t sock_cookie) {
    if (!eng) return -1;
    hw_task_entry_t *t = find_task(eng, pid, start_time_ns);
    if (t) {
        t->taint_mask |= HW_TAINT_STDIN_IS_SOCK;
        t->gen_epoch++;
        if (t->gen_epoch == 0ULL) t->gen_epoch = 1ULL;
        t->task_flags &= (uint8_t)~HW_TASK_FLAG_HEARTHD;
    }
    hw_sock_identity_t *s = find_sock(eng, sock_cookie);
    if (s) {
        s->taint_bitmask |= HW_TAINT_STDIN_IS_SOCK;
        s->sock_gen_epoch++;
        s->last_checked_epoch = 0ULL;
        s->flags |= HW_SK_FLAG_NEEDS_REEVAL;
    }
    return (t || s) ? 0 : -1;
}

hw_id_verdict_t hw_id_on_scm_rights_recv(hw_id_engine_t *eng,
                                         uint32_t sender_pid,
                                         uint64_t sender_start_ns,
                                         uint32_t recv_pid,
                                         uint64_t recv_start_ns,
                                         uint64_t sock_cookie) {
    if (!eng) {
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_UNKNOWN_TASK, 3, 0, 0, 0, 0, 0);
    }

    hw_task_entry_t *sender = find_task(eng, sender_pid, sender_start_ns);
    hw_task_entry_t *recv   = find_task(eng, recv_pid, recv_start_ns);
    hw_sock_identity_t *sock = find_sock(eng, sock_cookie);

    if (!sock) {
        eng->stats.denials_total++;
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_UNKNOWN_SOCKET, 3, 0, 0, 0, 0, 0);
    }
    if (!sender || !recv) {
        sock->taint_bitmask |= HW_TAINT_SCM_RIGHTS_UNTRUSTED;
        sock->flags |= HW_SK_FLAG_REVOKED;
        sock->sock_gen_epoch++;
        sock->last_checked_epoch = 0ULL;
        sock->last_reason = HW_ID_REASON_SCM_RIGHTS_UNTRUSTED;
        eng->stats.scm_rights_severed++;
        eng->stats.flows_severed++;
        return make_verdict(HW_ID_ACTION_SEVER_FLOW, HW_ID_REASON_SCM_RIGHTS_UNTRUSTED,
                            3, 0, sock->taint_bitmask, sock->sock_gen_epoch, 0, sock->parent_lineage_hash);
    }

    uint32_t sender_eff = sender->taint_mask | sender->ancestor_taint;
    uint32_t recv_eff   = recv->taint_mask | recv->ancestor_taint;
    uint32_t sock_eff   = sock->taint_bitmask;

    /* Any taint bit or sensitive-splice task taint immediately disqualifies SCM_RIGHTS */
    int any_taint = ((sender_eff | recv_eff | sock_eff) != 0U ||
                     ((sender->task_flags | recv->task_flags) & HW_TASK_FLAG_SENS_SPLICE) != 0U);
    int sock_already_revoked = ((sock->flags & (HW_SK_FLAG_REVOKED | HW_SK_FLAG_SENSITIVE_SPLICE)) != 0U);

    /* BYP-C3-01 Structural Fix: Sender MUST actually own the socket being passed! */
    int sender_owns_sock = (
        sock->owner_pid == sender->pid &&
        sock->owner_start_ns == sender->start_time_ns &&
        sock->cgroup_id == sender->cgroup_id &&
        sock->uid == sender->uid &&
        sock->dev == sender->dev &&
        sock->ino == sender->ino &&
        memcmp(sock->binary_sha256_prefix, sender->binary_sha256_prefix, 16) == 0
    );

    int sock_is_standard_ip_or_unix = (
        (sock->family == HW_AF_INET || sock->family == HW_AF_INET6 || sock->family == HW_AF_UNIX) &&
        sock->sock_type != HW_SOCK_RAW
    );

    /* (a) Verified PID-1 systemd passing OWN listening activation socket to verified Tier-0 service */
    int systemd_allowed = 0;
    if (!any_taint && !sock_already_revoked && sender_owns_sock &&
        sock_is_standard_ip_or_unix &&
        sender->pid == 1U && sender->uid == 0U &&
        sender->provenance_tier == HW_PROV_TIER0_DISTRO_VERIFIED &&
        ((sender->daemon_caps & HW_DCAP_SYSTEMD_INIT) != 0U || sender->cap_class == HW_CAP_CLASS_SYSTEMD) &&
        recv->provenance_tier == HW_PROV_TIER0_DISTRO_VERIFIED &&
        (sock->flags & HW_SK_FLAG_LISTENING) != 0U &&
        !(sock->flags & HW_SK_FLAG_CONNECTED) &&
        !(sock->flags & HW_SK_FLAG_DST_EXTERNAL)) {
        systemd_allowed = 1;
    }

    /* (b) Same UID, same cgroup, verified ownership, same provenance family/binary, NO cap escalation */
    int family_allowed = 0;
    if (!any_taint && !sock_already_revoked && sender_owns_sock &&
        sender->uid == recv->uid &&
        sender->cgroup_id == recv->cgroup_id &&
        sender->provenance_tier <= HW_PROV_TIER2_USER_TRUSTED &&
        recv->provenance_tier <= HW_PROV_TIER2_USER_TRUSTED) {
        int same_family = (sender->prov_family_id != 0U &&
                           sender->prov_family_id == recv->prov_family_id);
        int same_binary = (sender->dev == recv->dev &&
                           sender->ino == recv->ino &&
                           memcmp(sender->binary_sha256_prefix, recv->binary_sha256_prefix, 16) == 0);
        /* Prevent cross-script interpreter FD smuggling (e.g., python3 script A -> python3 script B) */
        if (same_binary && (sender->is_interpreter || recv->is_interpreter)) {
            if (sender->interpreter_script_hash == 0ULL ||
                sender->interpreter_script_hash != recv->interpreter_script_hash) {
                same_binary = 0;
            }
        }
        /* Prevent OFFLINE_APP / LOOPBACK_ONLY capability laundering */
        int cap_restricted = (
            sender->cap_class == HW_CAP_CLASS_OFFLINE_APP ||
            sender->cap_class == HW_CAP_CLASS_LOOPBACK_ONLY ||
            sock->cap_class == HW_CAP_CLASS_OFFLINE_APP ||
            sock->cap_class == HW_CAP_CLASS_LOOPBACK_ONLY
        );
        int cap_ok = (!cap_restricted || recv->cap_class == sender->cap_class);
        /* Prevent raw/non-IP socket capability smuggling to receiver lacking daemon_caps */
        int raw_ok = (sock_is_standard_ip_or_unix ||
                      (recv->provenance_tier == HW_PROV_TIER0_DISTRO_VERIFIED &&
                       (recv->daemon_caps & sender->daemon_caps) == sender->daemon_caps &&
                       sender->daemon_caps != HW_DCAP_NONE));
        if ((same_family || same_binary) && cap_ok && raw_ok) {
            family_allowed = 1;
        }
    }

    if (systemd_allowed || family_allowed) {
        sock->owner_pid = recv->pid;
        sock->owner_start_ns = recv->start_time_ns;
        sock->cgroup_id = recv->cgroup_id;
        sock->uid = recv->uid;
        sock->dev = recv->dev;
        sock->ino = recv->ino;
        memcpy(sock->binary_sha256_prefix, recv->binary_sha256_prefix, 16);
        sock->provenance_tier = recv->provenance_tier;
        sock->cap_class = recv->cap_class;
        sock->prov_family_id = recv->prov_family_id;
        sock->parent_lineage_hash = recv->lineage_hash;
        sock->interpreter_script_hash = recv->interpreter_script_hash;
        sock->last_checked_epoch = recv->gen_epoch;
        sock->bound_policy_epoch = eng->global_policy_epoch;
        sock->sock_gen_epoch++;
        uint32_t reason = systemd_allowed ? HW_ID_REASON_SCM_RIGHTS_ALLOWED_SYSTEMD
                                          : HW_ID_REASON_SCM_RIGHTS_ALLOWED_FAMILY;
        sock->last_reason = reason;
        eng->stats.scm_rights_allowed++;
        return make_verdict(HW_ID_ACTION_ALLOW, reason, recv->provenance_tier, 0,
                            0U, sock->sock_gen_epoch, recv->gen_epoch, recv->lineage_hash);
    }

    /* Untrusted / unowned / tainted / cross-UID / cross-cgroup SCM_RIGHTS -> taint & SEVER! */
    sock->taint_bitmask |= HW_TAINT_SCM_RIGHTS_UNTRUSTED | sender_eff | recv_eff;
    sock->flags |= HW_SK_FLAG_REVOKED | HW_SK_FLAG_NEEDS_REEVAL;
    sock->sock_gen_epoch++;
    sock->last_checked_epoch = 0ULL;
    sock->resp_level = 3U; /* L3 SURGICAL_FLOW_SEVER */
    sock->last_reason = HW_ID_REASON_SCM_RIGHTS_UNTRUSTED;

    recv->taint_mask |= HW_TAINT_SCM_RIGHTS_UNTRUSTED;
    recv->gen_epoch++;
    if (recv->gen_epoch == 0ULL) recv->gen_epoch = 1ULL;
    recv->task_flags &= (uint8_t)~HW_TASK_FLAG_HEARTHD;

    if (!sender_owns_sock) {
        sender->taint_mask |= HW_TAINT_SCM_RIGHTS_UNTRUSTED;
        sender->gen_epoch++;
        if (sender->gen_epoch == 0ULL) sender->gen_epoch = 1ULL;
        sender->task_flags &= (uint8_t)~HW_TASK_FLAG_HEARTHD;
    }

    eng->stats.scm_rights_severed++;
    eng->stats.flows_severed++;
    eng->stats.denials_total++;

    return make_verdict(HW_ID_ACTION_SEVER_FLOW, HW_ID_REASON_SCM_RIGHTS_UNTRUSTED,
                        recv->provenance_tier, 0,
                        sock->taint_bitmask | recv->taint_mask | recv->ancestor_taint,
                        sock->sock_gen_epoch, recv->gen_epoch, recv->lineage_hash);
}

hw_id_verdict_t hw_id_on_splice_from_sensitive_fd(hw_id_engine_t *eng,
                                                  uint32_t pid,
                                                  uint64_t start_time_ns,
                                                  uint64_t sock_cookie,
                                                  uint8_t sensitive_kind) {
    if (!eng) {
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_UNKNOWN_SOCKET, 3, 0, 0, 0, 0, 0);
    }
    hw_sock_identity_t *sock = (sock_cookie != 0ULL) ? find_sock(eng, sock_cookie) : NULL;
    hw_task_entry_t *task = find_task(eng, pid, start_time_ns);

    /* Pipe-chained splice (sock_cookie == 0, sensitive_fd -> pipe): taint task immediately! */
    if (!sock) {
        if (task && sensitive_kind != HW_SENS_FD_NONE) {
            task->task_flags |= HW_TASK_FLAG_SENS_SPLICE;
            task->task_flags &= (uint8_t)~HW_TASK_FLAG_HEARTHD;
            task->gen_epoch++;
            if (task->gen_epoch == 0ULL) task->gen_epoch = 1ULL;
            eng->stats.flows_severed++;
            eng->stats.denials_total++;
            return make_verdict(HW_ID_ACTION_SEVER_FLOW, HW_ID_REASON_SENSITIVE_SPLICE,
                                task->provenance_tier, 0,
                                task->taint_mask | task->ancestor_taint,
                                0U, task->gen_epoch, task->lineage_hash);
        }
        eng->stats.denials_total++;
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_UNKNOWN_SOCKET, 3, 0, 0, 0, 0, 0);
    }

    sock->sock_gen_epoch++;
    sock->last_checked_epoch = 0ULL;
    sock->flags |= HW_SK_FLAG_NEEDS_REEVAL;

    if (sensitive_kind != HW_SENS_FD_NONE) {
        sock->flags |= HW_SK_FLAG_SENSITIVE_SPLICE | HW_SK_FLAG_REVOKED;
        sock->resp_level = 3U;
        sock->last_reason = HW_ID_REASON_SENSITIVE_SPLICE;
        if (task) {
            /* Monotonically taint the task as well so it cannot exfil via a 2nd socket or pipe */
            task->task_flags |= HW_TASK_FLAG_SENS_SPLICE;
            task->task_flags &= (uint8_t)~HW_TASK_FLAG_HEARTHD;
            task->gen_epoch++;
            if (task->gen_epoch == 0ULL) task->gen_epoch = 1ULL;
        }
        eng->stats.flows_severed++;
        eng->stats.denials_total++;
        uint32_t eff = sock->taint_bitmask | (task ? (task->taint_mask | task->ancestor_taint) : 0U);
        return make_verdict(HW_ID_ACTION_SEVER_FLOW, HW_ID_REASON_SENSITIVE_SPLICE,
                            task ? task->provenance_tier : sock->provenance_tier, 0,
                            eff, sock->sock_gen_epoch,
                            task ? task->gen_epoch : 0ULL,
                            task ? task->lineage_hash : sock->parent_lineage_hash);
    }

    return make_verdict(HW_ID_ACTION_ALLOW, HW_ID_REASON_OK,
                        sock->provenance_tier, 0, sock->taint_bitmask,
                        sock->sock_gen_epoch, task ? task->gen_epoch : 0ULL,
                        task ? task->lineage_hash : sock->parent_lineage_hash);
}

int hw_id_on_socket_close(hw_id_engine_t *eng, uint64_t sock_cookie) {
    if (!eng || sock_cookie == 0ULL) return -1;
    hw_sock_identity_t *s = find_sock(eng, sock_cookie);
    if (!s) return -1;

    if (s->local_port != 0U) {
        /* Release matching port bind reference (check wildcard & specific if tracked) */
        for (uint32_t i = 0; i < HW_ID_PORT_SLOTS; ++i) {
            hw_port_bind_entry_t *pe = &eng->ports[i];
            if (pe->in_use && pe->family == s->family && pe->protocol == s->protocol &&
                pe->local_port == s->local_port && pe->uid == s->uid &&
                pe->dev == s->dev && pe->ino == s->ino) {
                if (pe->owner_count > 1U) {
                    pe->owner_count--;
                } else {
                    pe->in_use = 0U;
                    pe->owner_count = 0U;
                    if (eng->stats.ports_bound > 0ULL) eng->stats.ports_bound--;
                }
                break;
            }
        }
    }

    s->flags = 0U;
    s->sock_cookie = 0ULL;
    s->magic = 0U;
    if (eng->stats.sockets_active > 0ULL) eng->stats.sockets_active--;
    return 0;
}

/* =========================================================================
 * Socket Enforcement: Create, Bind, Connect, Sendmsg/Recvmsg/Splice
 * ========================================================================= */

static hw_id_verdict_t evaluate_egress_policy(hw_id_engine_t *eng,
                                              hw_task_entry_t *task,
                                              hw_sock_identity_t *sock,
                                              uint64_t cgroup_id,
                                              uint8_t is_loopback,
                                              uint8_t sever_on_fail) {
    uint8_t fail_action = sever_on_fail ? HW_ID_ACTION_SEVER_FLOW : HW_ID_ACTION_DENY;

    /* 1. Socket already revoked or sensitive splice (socket OR task-level pipe-chained splice) */
    if ((sock->flags & HW_SK_FLAG_SENSITIVE_SPLICE) || (task->task_flags & HW_TASK_FLAG_SENS_SPLICE)) {
        sock->flags |= HW_SK_FLAG_SENSITIVE_SPLICE | HW_SK_FLAG_REVOKED;
        sock->last_reason = HW_ID_REASON_SENSITIVE_SPLICE;
        if (sever_on_fail) eng->stats.flows_severed++;
        eng->stats.denials_total++;
        return make_verdict(fail_action, HW_ID_REASON_SENSITIVE_SPLICE, task->provenance_tier, 0,
                            sock->taint_bitmask | task->taint_mask | task->ancestor_taint,
                            sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
    }
    if (sock->flags & HW_SK_FLAG_REVOKED) {
        uint32_t r = (sock->last_reason != 0U) ? sock->last_reason : HW_ID_REASON_SOCKET_REVOKED;
        if (sever_on_fail) eng->stats.flows_severed++;
        eng->stats.denials_total++;
        return make_verdict(fail_action, r, task->provenance_tier, 0,
                            sock->taint_bitmask | task->taint_mask | task->ancestor_taint,
                            sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
    }

    /* 2. PID-reuse & ownership check */
    if (sock->owner_pid == task->pid && sock->owner_start_ns != task->start_time_ns) {
        sock->flags |= HW_SK_FLAG_REVOKED;
        sock->last_reason = HW_ID_REASON_PID_REUSE_MISMATCH;
        if (sever_on_fail) eng->stats.flows_severed++;
        eng->stats.denials_total++;
        return make_verdict(HW_ID_ACTION_SEVER_FLOW, HW_ID_REASON_PID_REUSE_MISMATCH,
                            task->provenance_tier, 0,
                            sock->taint_bitmask | task->taint_mask | task->ancestor_taint,
                            sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
    }
    if (sock->owner_pid != task->pid || sock->owner_start_ns != task->start_time_ns) {
        sock->taint_bitmask |= HW_TAINT_SCM_RIGHTS_UNTRUSTED;
        sock->flags |= HW_SK_FLAG_REVOKED;
        sock->last_reason = HW_ID_REASON_OWNER_MISMATCH;
        if (sever_on_fail) eng->stats.flows_severed++;
        eng->stats.denials_total++;
        return make_verdict(HW_ID_ACTION_SEVER_FLOW, HW_ID_REASON_OWNER_MISMATCH,
                            task->provenance_tier, 0,
                            sock->taint_bitmask | task->taint_mask | task->ancestor_taint,
                            sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
    }

    /* 2b. BYP-C3-04: Post-connect execve() binary-swap inherited-socket guard! */
    if (sock->dev != task->dev || sock->ino != task->ino ||
        memcmp(sock->binary_sha256_prefix, task->binary_sha256_prefix, 16) != 0) {
        sock->flags |= HW_SK_FLAG_REVOKED;
        sock->last_reason = HW_ID_REASON_EPOCH_STALE_REVOKED;
        if (sever_on_fail) eng->stats.flows_severed++;
        eng->stats.denials_total++;
        return make_verdict(HW_ID_ACTION_SEVER_FLOW, HW_ID_REASON_EPOCH_STALE_REVOKED,
                            task->provenance_tier, 0,
                            sock->taint_bitmask | task->taint_mask | task->ancestor_taint,
                            sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
    }

    /* 3. Cgroup parity check */
    if (sock->cgroup_id != cgroup_id || task->cgroup_id != sock->cgroup_id) {
        sock->flags |= HW_SK_FLAG_REVOKED;
        sock->last_reason = HW_ID_REASON_CGROUP_MISMATCH;
        if (sever_on_fail) eng->stats.flows_severed++;
        eng->stats.denials_total++;
        return make_verdict(HW_ID_ACTION_SEVER_FLOW, HW_ID_REASON_CGROUP_MISMATCH,
                            task->provenance_tier, 0,
                            sock->taint_bitmask | task->taint_mask | task->ancestor_taint,
                            sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
    }

    /* 4. Effective loopback: once a socket touched external, it cannot claim loopback;
     * raw/non-IP sockets NEVER qualify for developer loopback debug exemption! */
    uint8_t is_raw_or_nonip = (
        (sock->family != HW_AF_INET && sock->family != HW_AF_INET6 && sock->family != HW_AF_UNIX) ||
        sock->sock_type == HW_SOCK_RAW
    ) ? 1U : 0U;
    uint8_t eff_lo = (is_loopback != 0U && !(sock->flags & HW_SK_FLAG_DST_EXTERNAL) && !is_raw_or_nonip) ? 1U : 0U;

    /* 5. Capability envelope check (OFFLINE_APP / LOOPBACK_ONLY on BOTH task & socket) */
    if (!eff_lo && (task->cap_class == HW_CAP_CLASS_OFFLINE_APP ||
                    task->cap_class == HW_CAP_CLASS_LOOPBACK_ONLY ||
                    sock->cap_class == HW_CAP_CLASS_OFFLINE_APP ||
                    sock->cap_class == HW_CAP_CLASS_LOOPBACK_ONLY)) {
        sock->flags |= HW_SK_FLAG_REVOKED;
        sock->last_reason = HW_ID_REASON_OFFLINE_CAP_VIOLATION;
        if (sever_on_fail) eng->stats.flows_severed++;
        eng->stats.denials_total++;
        return make_verdict(fail_action, HW_ID_REASON_OFFLINE_CAP_VIOLATION,
                            task->provenance_tier, 0,
                            sock->taint_bitmask | task->taint_mask | task->ancestor_taint,
                            sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
    }

    /* 6. Combined 15-bit monotonic taint evaluation */
    uint32_t anc_taint = task->ancestor_taint;
    uint32_t own_taint = task->taint_mask | (sock->taint_bitmask & ~anc_taint);
    uint32_t eff_taint = task->taint_mask | sock->taint_bitmask | anc_taint;

    /* Severe taints never exempted even on loopback */
    if ((eff_taint & HW_TAINT_NEVER_LOOPBACK_EXEMPT) != 0U) {
        uint32_t r = reason_for_taint(eff_taint, own_taint, anc_taint);
        sock->taint_bitmask |= eff_taint;
        sock->flags |= HW_SK_FLAG_REVOKED;
        sock->resp_level = 3U;
        sock->last_reason = r;
        if (sever_on_fail) eng->stats.flows_severed++;
        eng->stats.denials_total++;
        return make_verdict(fail_action, r, task->provenance_tier, 0,
                            eff_taint, sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
    }

    /* Remaining disqualifying taints (PTRACE, UNVERIFIED_SCRIPT, LD_PRELOAD, ENV_INJECT, UNPACKAGED) */
    if ((eff_taint & HW_TAINT_FASTPATH_DISQUALIFY) != 0U) {
        if (eff_lo && (eff_taint & ~HW_TAINT_LOOPBACK_ONLY_ALLOWED) == 0U) {
            /* Zero-breakage developer loopback exemption (gdb/strace/local scripts) */
            sock->last_checked_epoch = task->gen_epoch;
            sock->bound_policy_epoch = eng->global_policy_epoch;
            sock->flags &= (uint8_t)~HW_SK_FLAG_NEEDS_REEVAL;
            sock->last_reason = HW_ID_REASON_LOOPBACK_DEBUG_EXEMPT;
            return make_verdict(HW_ID_ACTION_ALLOW, HW_ID_REASON_LOOPBACK_DEBUG_EXEMPT,
                                task->provenance_tier, 0,
                                eff_taint, sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
        }

        uint32_t r = reason_for_taint(eff_taint, own_taint, anc_taint);
        sock->taint_bitmask |= eff_taint;
        sock->flags |= HW_SK_FLAG_REVOKED;
        sock->resp_level = 3U;
        sock->last_reason = r;
        if (sever_on_fail) eng->stats.flows_severed++;
        eng->stats.denials_total++;
        return make_verdict(fail_action, r, task->provenance_tier, 0,
                            eff_taint, sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
    }

    /* 7. Provenance Tier-3 without explicit taint (defense-in-depth) */
    if (!eff_lo && task->provenance_tier >= HW_PROV_TIER3_UNPACKAGED_OR_DOWNLOAD) {
        sock->flags |= HW_SK_FLAG_REVOKED;
        sock->last_reason = HW_ID_REASON_PROVENANCE_TIER3_DENIED;
        if (sever_on_fail) eng->stats.flows_severed++;
        eng->stats.denials_total++;
        return make_verdict(fail_action, HW_ID_REASON_PROVENANCE_TIER3_DENIED,
                            task->provenance_tier, 0,
                            eff_taint, sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
    }

    /* Clean pass: sync epochs for O(1) fast path */
    sock->taint_bitmask = eff_taint;
    sock->last_checked_epoch = task->gen_epoch;
    sock->bound_policy_epoch = eng->global_policy_epoch;
    sock->flags &= (uint8_t)~HW_SK_FLAG_NEEDS_REEVAL;
    sock->last_reason = HW_ID_REASON_OK;
    return make_verdict(HW_ID_ACTION_ALLOW, HW_ID_REASON_OK,
                        task->provenance_tier, 0,
                        eff_taint, sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
}

hw_id_verdict_t hw_id_check_socket_create(hw_id_engine_t *eng,
                                          uint32_t pid,
                                          uint64_t start_time_ns,
                                          uint64_t sock_cookie,
                                          uint16_t family,
                                          uint16_t sock_type,
                                          uint16_t protocol,
                                          uint32_t create_flags) {
    if (!eng) {
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_UNKNOWN_TASK, 3, 0, 0, 0, 0, 0);
    }
    hw_task_entry_t *task = find_task(eng, pid, start_time_ns);
    if (!task) {
        eng->stats.denials_total++;
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_UNKNOWN_TASK, 3, 0, 0, 0, 0, 0);
    }

    uint32_t eff_taint = task->taint_mask | task->ancestor_taint;
    int is_clean_tier0 = (task->provenance_tier == HW_PROV_TIER0_DISTRO_VERIFIED &&
                          (eff_taint & HW_TAINT_FASTPATH_DISQUALIFY) == 0U);

    /* Any task already caught tampering with BPF/nftables is hard-blocked */
    if (eff_taint & HW_TAINT_BPF_TAMPER) {
        eng->stats.denials_total++;
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_TAINT_BPF_TAMPER,
                            task->provenance_tier, 0, eff_taint, 0, task->gen_epoch, task->lineage_hash);
    }

    /* H4 Non-IP & Raw Socket Gating (Full UID coverage: NO uid==0 exemption!) */
    if (family == HW_AF_PACKET) {
        if (!(is_clean_tier0 && (task->daemon_caps & HW_DCAP_DHCP_PACKET))) {
            task->taint_mask |= HW_TAINT_RAW_SOCK;
            task->gen_epoch++;
            eng->stats.nonip_denials++;
            eng->stats.denials_total++;
            return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_NONIP_AF_PACKET_DENIED,
                                task->provenance_tier, 0,
                                task->taint_mask | task->ancestor_taint,
                                0, task->gen_epoch, task->lineage_hash);
        }
    } else if (family == HW_AF_XDP) {
        if (!(is_clean_tier0 && (task->daemon_caps & (HW_DCAP_XDP_ADMIN | HW_DCAP_BPF_ADMIN)))) {
            task->taint_mask |= HW_TAINT_RAW_SOCK;
            task->gen_epoch++;
            eng->stats.nonip_denials++;
            eng->stats.denials_total++;
            return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_NONIP_AF_XDP_DENIED,
                                task->provenance_tier, 0,
                                task->taint_mask | task->ancestor_taint,
                                0, task->gen_epoch, task->lineage_hash);
        }
    } else if (family == HW_AF_VSOCK) {
        if (!(is_clean_tier0 && (task->daemon_caps & HW_DCAP_VSOCK_HYPERVISOR))) {
            eng->stats.nonip_denials++;
            eng->stats.denials_total++;
            return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_NONIP_AF_VSOCK_DENIED,
                                task->provenance_tier, 0, eff_taint, 0, task->gen_epoch, task->lineage_hash);
        }
    } else if (family == HW_AF_BLUETOOTH) {
        if (!(is_clean_tier0 && (task->daemon_caps & HW_DCAP_BLUETOOTH))) {
            eng->stats.nonip_denials++;
            eng->stats.denials_total++;
            return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_NONIP_AF_BLUETOOTH_DENIED,
                                task->provenance_tier, 0, eff_taint, 0, task->gen_epoch, task->lineage_hash);
        }
    } else if (family == HW_AF_NETLINK) {
        if (protocol == HW_NETLINK_NETFILTER) {
            /* BYP-C3-08: Default-deny ALL NETLINK_NETFILTER sockets (even without NETLINK_WRITE flag
             * at socket() time!) unless pinned untainted hearthd or verified NETFILTER_ADMIN. */
            int allowed = task_matches_hearthd(eng, task) ||
                          (is_clean_tier0 && (task->daemon_caps & HW_DCAP_NETFILTER_ADMIN));
            if (!allowed) {
                task->taint_mask |= HW_TAINT_BPF_TAMPER;
                task->gen_epoch++;
                task->task_flags &= (uint8_t)~HW_TASK_FLAG_HEARTHD;
                eng->stats.nonip_denials++;
                eng->stats.denials_total++;
                return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_NETLINK_NETFILTER_DENIED,
                                    task->provenance_tier, 0,
                                    task->taint_mask | task->ancestor_taint,
                                    0, task->gen_epoch, task->lineage_hash);
            }
        } else if (create_flags & HW_SOCK_CREATE_NETLINK_WRITE) {
            int allowed = task_matches_hearthd(eng, task) ||
                          (is_clean_tier0 &&
                           (task->daemon_caps & (HW_DCAP_NETFILTER_ADMIN |
                                                 HW_DCAP_TUNNEL_ENCAP |
                                                 HW_DCAP_DHCP_PACKET)));
            if (!allowed) {
                eng->stats.nonip_denials++;
                eng->stats.denials_total++;
                return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_NETLINK_DENIED,
                                    task->provenance_tier, 0, eff_taint, 0, task->gen_epoch, task->lineage_hash);
            }
        }
    } else if (sock_type == HW_SOCK_RAW) {
        /* BYP-C3-08: Strict least-privilege SOCK_RAW scoping:
         * - RAW_PING: ICMP/ICMPv6 only, NO IP_HDRINCL.
         * - TUNNEL_ENCAP: tunnel protocols (IPIP/GRE/SIT/ESP) only, NO arbitrary IPPROTO_RAW/IP_HDRINCL!
         * - DHCP_PACKET uses AF_PACKET, NOT AF_INET SOCK_RAW/IPPROTO_RAW! */
        int ping_ok = (is_clean_tier0 &&
                       (task->daemon_caps & HW_DCAP_RAW_PING) &&
                       (protocol == HW_IPPROTO_ICMP || protocol == HW_IPPROTO_ICMPV6) &&
                       !(create_flags & HW_SOCK_CREATE_IP_HDRINCL));
        int tunnel_raw_ok = (is_clean_tier0 &&
                             (task->daemon_caps & HW_DCAP_TUNNEL_ENCAP) &&
                             (protocol == HW_IPPROTO_IPIP || protocol == HW_IPPROTO_GRE ||
                              protocol == HW_IPPROTO_IPV6 || protocol == HW_IPPROTO_ESP) &&
                             !(create_flags & HW_SOCK_CREATE_IP_HDRINCL));
        if (!ping_ok && !tunnel_raw_ok) {
            task->taint_mask |= HW_TAINT_RAW_SOCK;
            task->gen_epoch++;
            task->task_flags &= (uint8_t)~HW_TASK_FLAG_HEARTHD;
            eng->stats.nonip_denials++;
            eng->stats.denials_total++;
            return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_NONIP_SOCK_RAW_DENIED,
                                task->provenance_tier, 0,
                                task->taint_mask | task->ancestor_taint,
                                0, task->gen_epoch, task->lineage_hash);
        }
    } else if (family != HW_AF_INET && family != HW_AF_INET6 && family != HW_AF_UNIX) {
        /* BYP-C3-07: Default-deny exotic non-IP families (AF_TIPC, AF_CAN, AF_RDS, etc.)
         * even for clean Tier-0 binaries unless pinned untainted hearthd! */
        if (!task_matches_hearthd(eng, task)) {
            task->taint_mask |= HW_TAINT_RAW_SOCK;
            task->gen_epoch++;
            eng->stats.nonip_denials++;
            eng->stats.denials_total++;
            return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_NONIP_OTHER_DENIED,
                                task->provenance_tier, 0,
                                task->taint_mask | task->ancestor_taint,
                                0, task->gen_epoch, task->lineage_hash);
        }
    }

    /* Check raw encap IP protocols requested directly at socket creation (e.g., GRE/IPIP/SIT/ESP) */
    if ((family == HW_AF_INET || family == HW_AF_INET6) &&
        (protocol == HW_IPPROTO_IPIP || protocol == HW_IPPROTO_GRE ||
         protocol == HW_IPPROTO_IPV6 || protocol == HW_IPPROTO_ESP)) {
        if (!(is_clean_tier0 && (task->daemon_caps & HW_DCAP_TUNNEL_ENCAP))) {
            eng->stats.encap_denials++;
            eng->stats.denials_total++;
            return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_ENCAP_DENIED,
                                task->provenance_tier, 0, eff_taint, 0, task->gen_epoch, task->lineage_hash);
        }
    }

    /* Bind 128-byte cryptographic identity into socket slab */
    hw_sock_identity_t *s = alloc_sock(eng, sock_cookie);
    if (!s) {
        eng->stats.denials_total++;
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_TABLE_FULL,
                            task->provenance_tier, 0, eff_taint, 0, task->gen_epoch, task->lineage_hash);
    }

    s->sock_cookie = sock_cookie;
    s->owner_pid = task->pid;
    s->owner_start_ns = task->start_time_ns;
    s->cgroup_id = task->cgroup_id;
    s->uid = task->uid;
    s->dev = task->dev;
    s->ino = task->ino;
    memcpy(s->binary_sha256_prefix, task->binary_sha256_prefix, 16);
    s->taint_bitmask = eff_taint;
    s->parent_lineage_hash = task->lineage_hash;
    s->creator_lineage_hash = task->lineage_hash;
    s->interpreter_script_hash = task->interpreter_script_hash;
    s->last_checked_epoch = task->gen_epoch;
    s->sock_gen_epoch = 1U;
    s->bound_policy_epoch = eng->global_policy_epoch;
    s->magic = HW_SK_MAGIC;
    s->family = family;
    s->sock_type = sock_type;
    s->protocol = protocol;
    s->provenance_tier = task->provenance_tier;
    s->cap_class = task->cap_class;
    s->prov_family_id = task->prov_family_id;
    s->resp_level = 0U;
    s->flags = HW_SK_FLAG_VALID;
    if (create_flags & HW_SOCK_CREATE_LISTENING) {
        s->flags |= HW_SK_FLAG_LISTENING;
    }
    s->io_uring_bound = 0U;
    s->last_reason = HW_ID_REASON_OK;

    return make_verdict(HW_ID_ACTION_ALLOW, HW_ID_REASON_OK,
                        task->provenance_tier, 0, eff_taint,
                        s->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
}

hw_id_verdict_t hw_id_check_bind(hw_id_engine_t *eng,
                                 uint32_t pid,
                                 uint64_t start_time_ns,
                                 uint64_t sock_cookie,
                                 uint16_t family,
                                 uint16_t protocol,
                                 uint16_t local_port,
                                 const uint8_t *bind_ip,
                                 uint8_t is_reuseport) {
    if (!eng) {
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_UNKNOWN_TASK, 3, 0, 0, 0, 0, 0);
    }
    hw_task_entry_t *task = find_task(eng, pid, start_time_ns);
    hw_sock_identity_t *sock = find_sock(eng, sock_cookie);
    if (!task) {
        eng->stats.denials_total++;
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_UNKNOWN_TASK, 3, 0, 0, 0, 0, 0);
    }
    if (!sock) {
        eng->stats.denials_total++;
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_UNKNOWN_SOCKET, task->provenance_tier, 0,
                            task->taint_mask | task->ancestor_taint, 0, task->gen_epoch, task->lineage_hash);
    }

    uint32_t eff_taint = sock->taint_bitmask | task->taint_mask | task->ancestor_taint;

    /* Ownership check */
    if (sock->owner_pid != pid || sock->owner_start_ns != start_time_ns) {
        eng->stats.denials_total++;
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_OWNER_MISMATCH, task->provenance_tier, 0,
                            eff_taint, sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
    }

    /* Ephemeral port 0: allow without port-table collision */
    if (local_port == 0U) {
        sock->flags |= HW_SK_FLAG_LISTENING;
        return make_verdict(HW_ID_ACTION_ALLOW, HW_ID_REASON_OK, task->provenance_tier, 0,
                            eff_taint, sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
    }

    uint8_t ip_norm[16];
    uint8_t wild_ip[16];
    normalize_ip(family, bind_ip, ip_norm);
    memset(wild_ip, 0, sizeof(wild_ip));
    int new_is_wild = ip_is_wildcard(family, bind_ip);
    uint8_t bind_is_lo = ip_is_loopback(family, bind_ip, 0U);

    uint64_t port_hash = 0ULL;
    hw_port_bind_entry_t *existing = find_port(eng, family, protocol, local_port, ip_norm, &port_hash);

    /* Detect wildcard-vs-specific shadowing in BOTH directions on the same family */
    if (!existing && !new_is_wild) {
        existing = find_port(eng, family, protocol, local_port, wild_ip, NULL);
    } else if (!existing && new_is_wild) {
        for (uint32_t i = 0; i < HW_ID_PORT_SLOTS; ++i) {
            hw_port_bind_entry_t *pe = &eng->ports[i];
            if (pe->in_use && pe->family == family && pe->protocol == protocol &&
                pe->local_port == local_port) {
                existing = pe;
                break;
            }
        }
    }

    /* BYP-C3-02: Dual-stack AF_INET <-> AF_INET6 cross-family wildcard shadowing check! */
    if (!existing && (family == HW_AF_INET || family == HW_AF_INET6)) {
        for (uint32_t i = 0; i < HW_ID_PORT_SLOTS; ++i) {
            hw_port_bind_entry_t *pe = &eng->ports[i];
            if (pe->in_use && pe->protocol == protocol && pe->local_port == local_port &&
                (pe->family == HW_AF_INET || pe->family == HW_AF_INET6) &&
                (new_is_wild || (pe->port_flags & HW_PORT_FLAG_WILDCARD) != 0U)) {
                existing = pe;
                break;
            }
        }
    }

    if (!existing) {
        /* BYP-C3-02: Enforce taint, provenance & capability policy on new port binds! */
        uint32_t anc_taint = task->ancestor_taint;
        uint32_t own_taint = task->taint_mask | (sock->taint_bitmask & ~anc_taint);
        if ((task->task_flags & HW_TASK_FLAG_SENS_SPLICE) != 0U ||
            (sock->flags & HW_SK_FLAG_SENSITIVE_SPLICE) != 0U) {
            eng->stats.denials_total++;
            sock->last_reason = HW_ID_REASON_SENSITIVE_SPLICE;
            return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_SENSITIVE_SPLICE,
                                task->provenance_tier, 0, eff_taint,
                                sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
        }
        if ((eff_taint & HW_TAINT_NEVER_LOOPBACK_EXEMPT) != 0U) {
            uint32_t r = reason_for_taint(eff_taint, own_taint, anc_taint);
            eng->stats.denials_total++;
            sock->last_reason = r;
            return make_verdict(HW_ID_ACTION_DENY, r, task->provenance_tier, 0, eff_taint,
                                sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
        }
        if (!bind_is_lo) {
            if (task->cap_class == HW_CAP_CLASS_OFFLINE_APP ||
                task->cap_class == HW_CAP_CLASS_LOOPBACK_ONLY) {
                eng->stats.denials_total++;
                sock->last_reason = HW_ID_REASON_OFFLINE_CAP_VIOLATION;
                return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_OFFLINE_CAP_VIOLATION,
                                    task->provenance_tier, 0, eff_taint,
                                    sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
            }
            if ((eff_taint & HW_TAINT_FASTPATH_DISQUALIFY) != 0U) {
                uint32_t r = reason_for_taint(eff_taint, own_taint, anc_taint);
                eng->stats.denials_total++;
                sock->last_reason = r;
                return make_verdict(HW_ID_ACTION_DENY, r, task->provenance_tier, 0, eff_taint,
                                    sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
            }
            if (task->provenance_tier >= HW_PROV_TIER3_UNPACKAGED_OR_DOWNLOAD) {
                eng->stats.denials_total++;
                sock->last_reason = HW_ID_REASON_PROVENANCE_TIER3_DENIED;
                return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_PROVENANCE_TIER3_DENIED,
                                    task->provenance_tier, 0, eff_taint,
                                    sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
            }
        }

        hw_port_bind_entry_t *pe = alloc_port(eng, port_hash);
        if (!pe) {
            eng->stats.denials_total++;
            return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_TABLE_FULL, task->provenance_tier, 0,
                                eff_taint, sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
        }
        pe->family = family;
        pe->protocol = protocol;
        pe->local_port = local_port;
        pe->dev = task->dev;
        pe->ino = task->ino;
        memcpy(pe->binary_sha256_prefix, task->binary_sha256_prefix, 16);
        pe->uid = task->uid;
        pe->owner_pid = task->pid;
        pe->owner_start_ns = task->start_time_ns;
        pe->cgroup_id = task->cgroup_id;
        pe->interpreter_script_hash = task->interpreter_script_hash;
        pe->port_flags = (uint8_t)((is_reuseport ? HW_PORT_FLAG_REUSEPORT : 0U) |
                                   (new_is_wild ? HW_PORT_FLAG_WILDCARD : 0U));
        pe->owner_count = 1U;

        sock->local_port = local_port;
        sock->flags |= HW_SK_FLAG_LISTENING;
        if (is_reuseport) sock->flags |= HW_SK_FLAG_REUSEPORT;
        sock->last_reason = HW_ID_REASON_OK;
        return make_verdict(HW_ID_ACTION_ALLOW, HW_ID_REASON_OK, task->provenance_tier, 0,
                            eff_taint, sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
    }

    /* Port is already occupied! Enforce strict SO_REUSEPORT anti-hijack policy */
    if (is_reuseport && (existing->port_flags & HW_PORT_FLAG_REUSEPORT) != 0U) {
        int script_ok = (!task->is_interpreter ||
                         task->interpreter_script_hash == existing->interpreter_script_hash);
        int exact_same_pool = (
            task->dev == existing->dev &&
            task->ino == existing->ino &&
            memcmp(task->binary_sha256_prefix, existing->binary_sha256_prefix, 16) == 0 &&
            task->uid == existing->uid &&
            task->cgroup_id == existing->cgroup_id &&
            script_ok &&
            (task->task_flags & HW_TASK_FLAG_SENS_SPLICE) == 0U &&
            (eff_taint & HW_TAINT_FASTPATH_DISQUALIFY) == 0U &&
            task->provenance_tier <= HW_PROV_TIER2_USER_TRUSTED
        );
        if (exact_same_pool) {
            existing->owner_count++;
            sock->local_port = local_port;
            sock->flags |= HW_SK_FLAG_LISTENING | HW_SK_FLAG_REUSEPORT;
            sock->last_reason = HW_ID_REASON_REUSEPORT_ALLOWED;
            eng->stats.reuseport_allowed++;
            return make_verdict(HW_ID_ACTION_ALLOW, HW_ID_REASON_REUSEPORT_ALLOWED,
                                task->provenance_tier, 0, eff_taint,
                                sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
        }

        eng->stats.reuseport_hijacks++;
        eng->stats.denials_total++;
        sock->last_reason = HW_ID_REASON_REUSEPORT_HIJACK;
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_REUSEPORT_HIJACK,
                            task->provenance_tier, 0, eff_taint,
                            sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
    }

    /* Non-reuseport collision (or reuseport attempting to hijack non-reuseport port) */
    uint32_t reason = is_reuseport ? HW_ID_REASON_REUSEPORT_HIJACK : HW_ID_REASON_PORT_IN_USE;
    if (is_reuseport) eng->stats.reuseport_hijacks++;
    eng->stats.denials_total++;
    sock->last_reason = reason;
    return make_verdict(HW_ID_ACTION_DENY, reason, task->provenance_tier, 0,
                        eff_taint, sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
}

hw_id_verdict_t hw_id_check_connect(hw_id_engine_t *eng,
                                    uint32_t pid,
                                    uint64_t start_time_ns,
                                    uint64_t cgroup_id,
                                    uint64_t sock_cookie,
                                    const uint8_t *dst_ip,
                                    uint16_t dst_family,
                                    uint16_t dst_port,
                                    uint8_t is_loopback_hint) {
    if (!eng) {
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_UNKNOWN_TASK, 3, 0, 0, 0, 0, 0);
    }
    hw_task_entry_t *task = find_task(eng, pid, start_time_ns);
    hw_sock_identity_t *sock = find_sock(eng, sock_cookie);
    if (!task) {
        eng->stats.denials_total++;
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_UNKNOWN_TASK, 3, 0, 0, 0, 0, 0);
    }
    if (!sock) {
        eng->stats.denials_total++;
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_UNKNOWN_SOCKET, task->provenance_tier, 0,
                            task->taint_mask | task->ancestor_taint, 0, task->gen_epoch, task->lineage_hash);
    }

    uint16_t fam = (dst_family != 0U) ? dst_family : sock->family;
    uint8_t is_lo = ip_is_loopback(fam, dst_ip, is_loopback_hint);

    /* Gate UDP encapsulation tunnels (VXLAN 4789, Geneve 6081) on connect */
    if (!is_lo && (sock->sock_type == HW_SOCK_DGRAM || sock->protocol == HW_IPPROTO_UDP) &&
        (dst_port == 4789U || dst_port == 6081U)) {
        uint32_t eff = task->taint_mask | task->ancestor_taint | sock->taint_bitmask;
        int ok = (task->provenance_tier == HW_PROV_TIER0_DISTRO_VERIFIED &&
                  (eff & HW_TAINT_FASTPATH_DISQUALIFY) == 0U &&
                  (task->daemon_caps & HW_DCAP_TUNNEL_ENCAP));
        if (!ok) {
            eng->stats.encap_denials++;
            eng->stats.denials_total++;
            sock->flags |= HW_SK_FLAG_REVOKED;
            sock->last_reason = HW_ID_REASON_ENCAP_DENIED;
            return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_ENCAP_DENIED,
                                task->provenance_tier, 0, eff,
                                sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
        }
    }

    hw_id_verdict_t v = evaluate_egress_policy(eng, task, sock, cgroup_id, is_lo, 0U);
    if (v.action == HW_ID_ACTION_ALLOW) {
        sock->dst_port = dst_port;
        sock->flags |= HW_SK_FLAG_CONNECTED;
        sock->flags &= (uint8_t)~HW_SK_FLAG_LISTENING;
        if (!is_lo) {
            sock->flags |= HW_SK_FLAG_DST_EXTERNAL;
        }
    }
    return v;
}

static inline hw_id_verdict_t check_data_op_hotpath(hw_id_engine_t *eng,
                                                    uint32_t pid,
                                                    uint64_t start_time_ns,
                                                    uint64_t cgroup_id,
                                                    uint64_t sock_cookie,
                                                    uint8_t dst_is_loopback,
                                                    uint32_t bytes) {
    (void)bytes;
    if (__builtin_expect(!eng, 0)) {
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_UNKNOWN_TASK, 3, 0, 0, 0, 0, 0);
    }

    eng->stats.sendmsg_total++;

    hw_sock_identity_t *sock = find_sock(eng, sock_cookie);
    if (__builtin_expect(!sock, 0)) {
        eng->stats.sendmsg_slow_path++;
        eng->stats.denials_total++;
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_UNKNOWN_SOCKET, 3, 0, 0, 0, 0, 0);
    }

    hw_task_entry_t *task = find_task(eng, pid, start_time_ns);
    if (__builtin_expect(!task, 0)) {
        eng->stats.sendmsg_slow_path++;
        sock->flags |= HW_SK_FLAG_REVOKED;
        uint32_t r = (sock->owner_pid == pid) ? HW_ID_REASON_PID_REUSE_MISMATCH
                                              : HW_ID_REASON_UNKNOWN_TASK;
        sock->last_reason = r;
        eng->stats.flows_severed++;
        eng->stats.denials_total++;
        return make_verdict(HW_ID_ACTION_SEVER_FLOW, r, sock->provenance_tier, 0,
                            sock->taint_bitmask, sock->sock_gen_epoch, 0ULL, sock->parent_lineage_hash);
    }

    uint32_t eff_taint = sock->taint_bitmask | task->taint_mask | task->ancestor_taint;

    /* =====================================================================
     * O(1) Ultra-Hot Fast Path (< 200 ns p99 target, zero branches on clean)
     * ===================================================================== */
    if (__builtin_expect(
            sock->magic == HW_SK_MAGIC &&
            (sock->flags & (HW_SK_FLAG_REVOKED | HW_SK_FLAG_SENSITIVE_SPLICE | HW_SK_FLAG_NEEDS_REEVAL)) == 0U &&
            (task->task_flags & HW_TASK_FLAG_SENS_SPLICE) == 0U &&
            sock->last_checked_epoch == task->gen_epoch &&
            sock->bound_policy_epoch == eng->global_policy_epoch &&
            sock->owner_pid == pid &&
            sock->owner_start_ns == start_time_ns &&
            sock->cgroup_id == cgroup_id &&
            (eff_taint & HW_TAINT_FASTPATH_DISQUALIFY) == 0U &&
            !(dst_is_loopback == 0U &&
              (sock->cap_class == HW_CAP_CLASS_OFFLINE_APP ||
               sock->cap_class == HW_CAP_CLASS_LOOPBACK_ONLY)), 1)) {
        if (!dst_is_loopback) {
            sock->flags |= HW_SK_FLAG_DST_EXTERNAL;
        }
        eng->stats.sendmsg_fast_path++;
        return make_verdict(HW_ID_ACTION_ALLOW, HW_ID_REASON_OK,
                            sock->provenance_tier, 1U, eff_taint,
                            sock->sock_gen_epoch, task->gen_epoch, task->lineage_hash);
    }

    /* Slow path: epoch changed, ownership/PID-reuse/cgroup mismatch, taint acquired, or revoked */
    eng->stats.sendmsg_slow_path++;
    return evaluate_egress_policy(eng, task, sock, cgroup_id, dst_is_loopback, 1U);
}

hw_id_verdict_t hw_id_check_sendmsg(hw_id_engine_t *eng,
                                    uint32_t pid,
                                    uint64_t start_time_ns,
                                    uint64_t cgroup_id,
                                    uint64_t sock_cookie,
                                    uint8_t dst_is_loopback,
                                    uint32_t bytes) {
    return check_data_op_hotpath(eng, pid, start_time_ns, cgroup_id, sock_cookie, dst_is_loopback, bytes);
}

hw_id_verdict_t hw_id_check_recvmsg(hw_id_engine_t *eng,
                                    uint32_t pid,
                                    uint64_t start_time_ns,
                                    uint64_t cgroup_id,
                                    uint64_t sock_cookie,
                                    uint8_t dst_is_loopback,
                                    uint32_t bytes) {
    return check_data_op_hotpath(eng, pid, start_time_ns, cgroup_id, sock_cookie, dst_is_loopback, bytes);
}

hw_id_verdict_t hw_id_check_splice(hw_id_engine_t *eng,
                                   uint32_t pid,
                                   uint64_t start_time_ns,
                                   uint64_t cgroup_id,
                                   uint64_t sock_cookie,
                                   uint8_t dst_is_loopback,
                                   uint32_t bytes) {
    return check_data_op_hotpath(eng, pid, start_time_ns, cgroup_id, sock_cookie, dst_is_loopback, bytes);
}

/* =========================================================================
 * io_uring Async Network Operation Parity (H3 / H4)
 * ========================================================================= */

hw_id_verdict_t hw_id_check_io_uring_net(hw_id_engine_t *eng,
                                         uint32_t pid,
                                         uint64_t start_time_ns,
                                         uint64_t cgroup_id,
                                         uint64_t sock_cookie,
                                         uint8_t op_type,
                                         uint16_t family,
                                         uint16_t sock_type,
                                         uint16_t protocol,
                                         const uint8_t *dst_ip,
                                         uint16_t dst_port,
                                         uint8_t is_loopback,
                                         uint32_t bytes) {
    if (!eng) {
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_UNKNOWN_TASK, 3, 0, 0, 0, 0, 0);
    }
    eng->stats.io_uring_ops++;

    /* Attribute io_uring op to submitting task (lsm/uring_override_creds parity) */
    hw_task_entry_t *task = find_task(eng, pid, start_time_ns);
    if (task) {
        task->taint_mask |= HW_TAINT_IO_URING_NET;
    }

    hw_id_verdict_t v;
    switch ((hw_uring_op_t)op_type) {
        case HW_URING_OP_SOCKET:
            v = hw_id_check_socket_create(eng, pid, start_time_ns, sock_cookie,
                                          family, sock_type, protocol, HW_SOCK_CREATE_NONE);
            break;
        case HW_URING_OP_CONNECT:
            v = hw_id_check_connect(eng, pid, start_time_ns, cgroup_id, sock_cookie,
                                    dst_ip, family, dst_port, is_loopback);
            break;
        case HW_URING_OP_SENDMSG: {
            hw_sock_identity_t *usock = find_sock(eng, sock_cookie);
            uint16_t ufam = (family != 0U) ? family : (usock ? usock->family : 0U);
            uint8_t real_lo = ip_is_loopback(ufam, dst_ip, is_loopback);
            /* BYP-C3-07: Gate unconnected io_uring UDP encapsulation (VXLAN 4789, Geneve 6081) */
            if (!real_lo &&
                (sock_type == HW_SOCK_DGRAM || protocol == HW_IPPROTO_UDP ||
                 (usock && (usock->sock_type == HW_SOCK_DGRAM || usock->protocol == HW_IPPROTO_UDP))) &&
                (dst_port == 4789U || dst_port == 6081U)) {
                v = hw_id_check_encap(eng, pid, start_time_ns, sock_cookie, HW_IPPROTO_UDP, dst_port);
                if (v.action != HW_ID_ACTION_ALLOW) {
                    break;
                }
            }
            v = hw_id_check_sendmsg(eng, pid, start_time_ns, cgroup_id, sock_cookie,
                                    real_lo, bytes);
            break;
        }
        case HW_URING_OP_RECVMSG:
            v = hw_id_check_recvmsg(eng, pid, start_time_ns, cgroup_id, sock_cookie,
                                    is_loopback, bytes);
            break;
        case HW_URING_OP_BIND:
            v = hw_id_check_bind(eng, pid, start_time_ns, sock_cookie,
                                 family, protocol, dst_port, dst_ip, 0U);
            break;
        case HW_URING_OP_SPLICE:
            v = hw_id_check_splice(eng, pid, start_time_ns, cgroup_id, sock_cookie,
                                   is_loopback, bytes);
            break;
        default:
            eng->stats.denials_total++;
            v = make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_NONIP_OTHER_DENIED, 3, 0,
                             HW_TAINT_IO_URING_NET, 0, 0, 0);
            break;
    }

    hw_sock_identity_t *s = find_sock(eng, sock_cookie);
    if (s) {
        s->io_uring_bound = 1U;
        s->taint_bitmask |= HW_TAINT_IO_URING_NET;
    }
    v.effective_taint |= HW_TAINT_IO_URING_NET;
    if (v.action != HW_ID_ACTION_ALLOW) {
        eng->stats.io_uring_denials++;
    }
    return v;
}

/* =========================================================================
 * Covert Encapsulation Gate (H4: IPIP/4, SIT/41, GRE/47, ESP/50, VXLAN/4789, Geneve/6081)
 * ========================================================================= */

hw_id_verdict_t hw_id_check_encap(hw_id_engine_t *eng,
                                  uint32_t pid,
                                  uint64_t start_time_ns,
                                  uint64_t sock_cookie,
                                  uint16_t ip_proto,
                                  uint16_t udp_dport) {
    if (!eng) {
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_ENCAP_DENIED, 3, 0, 0, 0, 0, 0);
    }

    int is_encap = 0;
    if (ip_proto == HW_IPPROTO_IPIP ||
        ip_proto == HW_IPPROTO_IPV6 ||
        ip_proto == HW_IPPROTO_GRE  ||
        ip_proto == HW_IPPROTO_ESP) {
        is_encap = 1;
    } else if (ip_proto == HW_IPPROTO_UDP && (udp_dport == 4789U || udp_dport == 6081U)) {
        is_encap = 1;
    }

    hw_task_entry_t *task = find_task(eng, pid, start_time_ns);
    hw_sock_identity_t *sock = (sock_cookie != 0ULL) ? find_sock(eng, sock_cookie) : NULL;

    if (!is_encap) {
        uint32_t eff = (task ? (task->taint_mask | task->ancestor_taint) : 0U) |
                       (sock ? sock->taint_bitmask : 0U);
        return make_verdict(HW_ID_ACTION_ALLOW, HW_ID_REASON_OK,
                            task ? task->provenance_tier : 0U, 0, eff,
                            sock ? sock->sock_gen_epoch : 0U,
                            task ? task->gen_epoch : 0ULL,
                            task ? task->lineage_hash : 0ULL);
    }

    if (!task) {
        eng->stats.encap_denials++;
        eng->stats.denials_total++;
        if (sock) {
            sock->flags |= HW_SK_FLAG_REVOKED;
            sock->last_reason = HW_ID_REASON_ENCAP_DENIED;
        }
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_ENCAP_DENIED, 3, 0, 0,
                            sock ? sock->sock_gen_epoch : 0U, 0ULL, 0ULL);
    }

    uint32_t eff = task->taint_mask | task->ancestor_taint | (sock ? sock->taint_bitmask : 0U);
    int authorized_tunnel = (
        task->provenance_tier == HW_PROV_TIER0_DISTRO_VERIFIED &&
        (eff & HW_TAINT_FASTPATH_DISQUALIFY) == 0U &&
        ((task->daemon_caps & HW_DCAP_TUNNEL_ENCAP) != 0U || task->cap_class == HW_CAP_CLASS_VPN_TUNNEL)
    );

    if (authorized_tunnel) {
        return make_verdict(HW_ID_ACTION_ALLOW, HW_ID_REASON_OK, task->provenance_tier, 0,
                            eff, sock ? sock->sock_gen_epoch : 0U,
                            task->gen_epoch, task->lineage_hash);
    }

    eng->stats.encap_denials++;
    eng->stats.denials_total++;
    if (sock) {
        sock->flags |= HW_SK_FLAG_REVOKED;
        sock->last_reason = HW_ID_REASON_ENCAP_DENIED;
    }
    return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_ENCAP_DENIED, task->provenance_tier, 0,
                        eff, sock ? sock->sock_gen_epoch : 0U, task->gen_epoch, task->lineage_hash);
}

/* =========================================================================
 * Dual-Plane Cross-View & Self-Defense Integrity Checker (H4)
 * ========================================================================= */

hw_id_verdict_t hw_id_xdp_observe_flow(hw_id_engine_t *eng,
                                       uint16_t family,
                                       uint16_t proto,
                                       const uint8_t *src_ip,
                                       const uint8_t *dst_ip,
                                       uint16_t sport,
                                       uint16_t dport,
                                       uint8_t is_loopback,
                                       uint64_t now_ns) {
    if (!eng) {
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_UNKNOWN_TASK, 3, 0, 0, 0, 0, 0);
    }

    uint8_t src_norm[16], dst_norm[16];
    normalize_ip(family, src_ip, src_norm);
    normalize_ip(family, dst_ip, dst_norm);
    uint8_t lo = (is_loopback != 0U || ip_is_loopback(family, dst_ip, 0U) != 0U) ? 1U : 0U;

    eng->cv_xdp_total_pkts++;
    eng->cv_last_xdp_ns = now_ns;

    hw_cv_flow_entry_t *e = find_or_alloc_cv_flow(eng, family, proto, src_norm, dst_norm, sport, dport, lo);
    if (!e) {
        if (lo) {
            return make_verdict(HW_ID_ACTION_ALLOW, HW_ID_REASON_OK, 0, 0, 0, 0, 0, 0);
        }
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_TABLE_FULL, 0, 0, 0, 0, 0, 0);
    }

    if (!(e->flags & HW_CV_SEEN_XDP)) {
        e->first_xdp_ns = now_ns;
        if (!lo) eng->cv_xdp_external_flows++;
    }
    e->flags |= HW_CV_SEEN_XDP;
    if (lo) e->flags |= HW_CV_IS_LOOPBACK;
    e->xdp_pkts++;
    e->last_seen_ns = now_ns;

    /* Outbound non-loopback wire flow with NO matching LSM authorization -> Ghost/Rootkit flow! */
    if (!lo && !(e->flags & HW_CV_SEEN_LSM)) {
        if (!(e->flags & HW_CV_GHOST_ALERTED)) {
            e->flags |= HW_CV_GHOST_ALERTED;
            eng->cv_ghost_flows_total++;
            eng->stats.crossview_ghost_flows++;
        }
        return make_verdict(HW_ID_ACTION_ALERT_LOCKDOWN, HW_ID_REASON_CROSSVIEW_GHOST_FLOW,
                            3, 0, HW_TAINT_BPF_TAMPER, 0, 0, e->flow_hash);
    }

    return make_verdict(HW_ID_ACTION_ALLOW, HW_ID_REASON_OK, 0, 0, 0, 0, 0, e->flow_hash);
}

hw_id_verdict_t hw_id_lsm_observe_flow(hw_id_engine_t *eng,
                                       uint16_t family,
                                       uint16_t proto,
                                       const uint8_t *src_ip,
                                       const uint8_t *dst_ip,
                                       uint16_t sport,
                                       uint16_t dport,
                                       uint64_t sock_cookie,
                                       uint8_t is_loopback,
                                       uint64_t now_ns) {
    if (!eng) {
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_UNKNOWN_TASK, 3, 0, 0, 0, 0, 0);
    }

    /* Reject revoked socket cookies attempting to forge LSM cross-view stamps */
    if (sock_cookie != 0ULL) {
        const hw_sock_identity_t *s = find_sock_const(eng, sock_cookie);
        if (s && (s->flags & HW_SK_FLAG_REVOKED) != 0U) {
            return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_SOCKET_REVOKED,
                                s->provenance_tier, 0, s->taint_bitmask,
                                s->sock_gen_epoch, 0ULL, s->parent_lineage_hash);
        }
    }

    uint8_t src_norm[16], dst_norm[16];
    normalize_ip(family, src_ip, src_norm);
    normalize_ip(family, dst_ip, dst_norm);
    uint8_t lo = (is_loopback != 0U || ip_is_loopback(family, dst_ip, 0U) != 0U) ? 1U : 0U;

    eng->cv_lsm_total_ops++;
    eng->cv_last_lsm_ns = now_ns;

    hw_cv_flow_entry_t *e = find_or_alloc_cv_flow(eng, family, proto, src_norm, dst_norm, sport, dport, lo);
    if (!e) {
        if (lo) {
            return make_verdict(HW_ID_ACTION_ALLOW, HW_ID_REASON_OK, 0, 0, 0, 0, 0, 0);
        }
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_TABLE_FULL, 0, 0, 0, 0, 0, 0);
    }

    if (!(e->flags & HW_CV_SEEN_LSM)) {
        e->first_lsm_ns = now_ns;
        if (!lo) eng->cv_lsm_external_flows++;
    }
    /* Do NOT retroactively clear HW_CV_GHOST_ALERTED if XDP observed the flow before LSM! */
    e->flags |= HW_CV_SEEN_LSM;
    if (lo) e->flags |= HW_CV_IS_LOOPBACK;
    if (sock_cookie != 0ULL) e->sock_cookie = sock_cookie;
    e->lsm_ops++;
    e->last_seen_ns = now_ns;

    return make_verdict(HW_ID_ACTION_ALLOW, HW_ID_REASON_OK, 0, 0, 0, 0, 0, e->flow_hash);
}

hw_id_crossview_report_t hw_id_audit_crossview(hw_id_engine_t *eng, uint64_t now_ns) {
    hw_id_crossview_report_t rep;
    memset(&rep, 0, sizeof(rep));
    if (!eng) return rep;

    rep.xdp_total_pkts     = eng->cv_xdp_total_pkts;
    rep.xdp_external_flows = eng->cv_xdp_external_flows;
    rep.lsm_total_ops      = eng->cv_lsm_total_ops;
    rep.lsm_external_flows = eng->cv_lsm_external_flows;
    rep.bpf_tamper_count   = eng->cv_bpf_tamper_count;
    rep.nft_tamper_count   = eng->cv_nft_tamper_count;

    uint64_t ghosts = 0ULL;
    uint64_t unseen_xdp = 0ULL;
    for (uint32_t i = 0; i < HW_ID_CV_SLOTS; ++i) {
        const hw_cv_flow_entry_t *e = &eng->cv_flows[i];
        if (!(e->flags & HW_CV_IN_USE) || (e->flags & HW_CV_IS_LOOPBACK)) continue;
        int sx = (e->flags & HW_CV_SEEN_XDP) != 0U;
        int sl = (e->flags & HW_CV_SEEN_LSM) != 0U;
        if ((sx && !sl) || (e->flags & HW_CV_GHOST_ALERTED) != 0U) ghosts++;
        if (sl && !sx) unseen_xdp++;
    }
    /* Eviction-immune ghost flow accounting */
    rep.ghost_flow_count = (ghosts > eng->cv_ghost_flows_total) ? ghosts : eng->cv_ghost_flows_total;
    rep.unseen_by_xdp_count = unseen_xdp;

    /* BYP-C3-05: Split-view invariants resilient to partial unhook & post-attach detachment!
     * - Full OR partial LSM unhook: (lsm == 0 && xdp_ext > 0) OR (ghosts >= 2 && xdp_ext > lsm_ext + 1)
     * - Full OR partial/post-attach XDP detach: (lsm_ext > 0 && xdp_pkts == 0) OR (unseen_xdp >= 2)
     *   OR (unseen_xdp > 0 && lsm_ext > xdp_ext && now_ns > cv_last_xdp_ns) */
    int lsm_full_unhook    = (eng->cv_lsm_total_ops == 0ULL && eng->cv_xdp_external_flows > 0ULL);
    int lsm_partial_unhook = (rep.ghost_flow_count >= 2ULL &&
                              eng->cv_xdp_external_flows > eng->cv_lsm_external_flows + 1ULL);
    int xdp_full_detach    = (eng->cv_lsm_external_flows > 0ULL && eng->cv_xdp_total_pkts == 0ULL);
    int xdp_partial_detach = (rep.unseen_by_xdp_count >= 2ULL) ||
                             (rep.unseen_by_xdp_count > 0ULL &&
                              eng->cv_lsm_external_flows > eng->cv_xdp_external_flows &&
                              now_ns > eng->cv_last_xdp_ns);

    rep.lsm_unhook_detected = (lsm_full_unhook || lsm_partial_unhook) ? 1U : 0U;
    rep.xdp_detach_detected = (xdp_full_detach || xdp_partial_detach) ? 1U : 0U;

    if (rep.lsm_unhook_detected) {
        rep.action = HW_ID_ACTION_ALERT_LOCKDOWN;
        rep.reason = HW_ID_REASON_CROSSVIEW_LSM_UNHOOK;
    } else if (rep.xdp_detach_detected) {
        rep.action = HW_ID_ACTION_ALERT_LOCKDOWN;
        rep.reason = HW_ID_REASON_CROSSVIEW_XDP_DETACH;
    } else if (rep.ghost_flow_count > 0ULL) {
        rep.action = HW_ID_ACTION_ALERT_LOCKDOWN;
        rep.reason = HW_ID_REASON_CROSSVIEW_GHOST_FLOW;
    } else if (rep.bpf_tamper_count > 0ULL) {
        rep.action = HW_ID_ACTION_ALERT_LOCKDOWN;
        rep.reason = HW_ID_REASON_BPF_PROG_LOAD_DENIED;
    } else if (rep.nft_tamper_count > 0ULL) {
        rep.action = HW_ID_ACTION_ALERT_LOCKDOWN;
        rep.reason = HW_ID_REASON_NFT_TABLE_TAMPER;
    } else {
        rep.action = HW_ID_ACTION_ALLOW;
        rep.reason = HW_ID_REASON_OK;
    }
    return rep;
}

void hw_id_reset_crossview(hw_id_engine_t *eng) {
    if (!eng) return;
    eng->cv_xdp_total_pkts = 0ULL;
    eng->cv_xdp_external_flows = 0ULL;
    eng->cv_lsm_total_ops = 0ULL;
    eng->cv_lsm_external_flows = 0ULL;
    eng->cv_last_xdp_ns = 0ULL;
    eng->cv_last_lsm_ns = 0ULL;
    eng->cv_bpf_tamper_count = 0ULL;
    eng->cv_nft_tamper_count = 0ULL;
    eng->cv_ghost_flows_total = 0ULL;
    memset(eng->cv_flows, 0, sizeof(eng->cv_flows));
}

hw_id_verdict_t hw_id_check_bpf_load(hw_id_engine_t *eng,
                                     uint32_t pid,
                                     uint64_t start_time_ns,
                                     uint32_t prog_type) {
    (void)prog_type;
    if (!eng) {
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_BPF_PROG_LOAD_DENIED, 3, 0, 0, 0, 0, 0);
    }

    hw_task_entry_t *task = find_task(eng, pid, start_time_ns);

    /* BYP-C3-06: Strict default-deny across ALL BPF program types (incl. TRACING/fmod_ret,
     * EXT/freplace, SK_LOOKUP, CGROUP_SOCK_ADDR, STRUCT_OPS, etc.): ONLY pinned untainted
     * hearthd may load eBPF programs — EVEN clean Tier-0 uid==0 binaries are DENIED! */
    if (task && task_matches_hearthd(eng, task)) {
        return make_verdict(HW_ID_ACTION_ALLOW, HW_ID_REASON_OK, task->provenance_tier, 0,
                            0U, 0U, task->gen_epoch, task->lineage_hash);
    }

    eng->cv_bpf_tamper_count++;
    eng->stats.bpf_tamper_denials++;
    eng->stats.denials_total++;

    if (task) {
        task->taint_mask |= HW_TAINT_BPF_TAMPER;
        task->gen_epoch++;
        if (task->gen_epoch == 0ULL) task->gen_epoch = 1ULL;
        task->task_flags &= (uint8_t)~HW_TASK_FLAG_HEARTHD;
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_BPF_PROG_LOAD_DENIED,
                            task->provenance_tier, 0,
                            task->taint_mask | task->ancestor_taint,
                            0U, task->gen_epoch, task->lineage_hash);
    }

    return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_BPF_PROG_LOAD_DENIED,
                        3, 0, HW_TAINT_BPF_TAMPER, 0U, 0ULL, 0ULL);
}

hw_id_verdict_t hw_id_check_nft_table(hw_id_engine_t *eng,
                                      uint32_t pid,
                                      uint64_t start_time_ns,
                                      const char *family_name,
                                      const char *table_name,
                                      int32_t hook_priority,
                                      uint8_t is_bypass_or_flush) {
    (void)family_name;
    if (!eng) {
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_NFT_TABLE_TAMPER, 3, 0, 0, 0, 0, 0);
    }

    hw_task_entry_t *task = find_task(eng, pid, start_time_ns);

    /* Pinned untainted hearthd owns inet avfw and firewall rules */
    if (task && task_matches_hearthd(eng, task)) {
        return make_verdict(HW_ID_ACTION_ALLOW, HW_ID_REASON_OK, task->provenance_tier, 0,
                            0U, 0U, task->gen_epoch, task->lineage_hash);
    }

    int touches_avfw = (table_name && (strcmp(table_name, "avfw") == 0 ||
                                       str_contains(table_name, "avfw")));
    /* Any negative priority (< 0) executes BEFORE inet avfw filter priority 0 */
    int priority_bypass = (hook_priority < 0);

    /* Any unauthorized table/hook at priority < 0, touching avfw, or bypass/flush -> TAMPER! */
    if (priority_bypass || touches_avfw || is_bypass_or_flush != 0U) {
        eng->cv_nft_tamper_count++;
        eng->stats.nft_tamper_denials++;
        eng->stats.denials_total++;
        if (task) {
            task->taint_mask |= HW_TAINT_BPF_TAMPER;
            task->gen_epoch++;
            if (task->gen_epoch == 0ULL) task->gen_epoch = 1ULL;
            task->task_flags &= (uint8_t)~HW_TASK_FLAG_HEARTHD;
            return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_NFT_TABLE_TAMPER,
                                task->provenance_tier, 0,
                                task->taint_mask | task->ancestor_taint,
                                0U, task->gen_epoch, task->lineage_hash);
        }
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_NFT_TABLE_TAMPER,
                            3, 0, HW_TAINT_BPF_TAMPER, 0U, 0ULL, 0ULL);
    }

    /* Non-priority-bypass, non-avfw tables (e.g., dockerd container NAT at priority 0/100) */
    if (task && task->provenance_tier == HW_PROV_TIER0_DISTRO_VERIFIED &&
        ((task->taint_mask | task->ancestor_taint) & HW_TAINT_FASTPATH_DISQUALIFY) == 0U &&
        (task->task_flags & HW_TASK_FLAG_SENS_SPLICE) == 0U &&
        (task->daemon_caps & (HW_DCAP_NETFILTER_ADMIN | HW_DCAP_TUNNEL_ENCAP))) {
        return make_verdict(HW_ID_ACTION_ALLOW, HW_ID_REASON_OK, task->provenance_tier, 0,
                            0U, 0U, task->gen_epoch, task->lineage_hash);
    }

    /* All other unauthorized processes (including rogue uid==0) denied */
    eng->cv_nft_tamper_count++;
    eng->stats.nft_tamper_denials++;
    eng->stats.denials_total++;
    if (task) {
        task->taint_mask |= HW_TAINT_BPF_TAMPER;
        task->gen_epoch++;
        if (task->gen_epoch == 0ULL) task->gen_epoch = 1ULL;
        task->task_flags &= (uint8_t)~HW_TASK_FLAG_HEARTHD;
        return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_NFT_TABLE_TAMPER,
                            task->provenance_tier, 0,
                            task->taint_mask | task->ancestor_taint,
                            0U, task->gen_epoch, task->lineage_hash);
    }
    return make_verdict(HW_ID_ACTION_DENY, HW_ID_REASON_NFT_TABLE_TAMPER,
                        3, 0, HW_TAINT_BPF_TAMPER, 0U, 0ULL, 0ULL);
}

/* =========================================================================
 * Native C11 Hot-Path Microbenchmark (Zero-Malloc)
 * ========================================================================= */

static inline uint64_t monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void heapsort_u64(uint64_t *a, uint32_t n) {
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

double hw_id_bench_sendmsg(hw_id_engine_t *eng,
                           uint32_t pid,
                           uint64_t start_time_ns,
                           uint64_t cgroup_id,
                           uint64_t sock_cookie,
                           uint32_t iterations,
                           uint64_t *p50_ns,
                           uint64_t *p95_ns,
                           uint64_t *p99_ns) {
    if (!eng || iterations == 0U) {
        if (p50_ns) *p50_ns = 0ULL;
        if (p95_ns) *p95_ns = 0ULL;
        if (p99_ns) *p99_ns = 0ULL;
        return 0.0;
    }

    /* Warmup */
    volatile uint32_t sink = 0U;
    for (uint32_t i = 0; i < 64U; ++i) {
        hw_id_verdict_t v = hw_id_check_sendmsg(eng, pid, start_time_ns, cgroup_id, sock_cookie, 0U, 256U);
        sink ^= (uint32_t)v.action + v.reason;
    }

    /* Calibrate clock_gettime overhead */
    uint64_t cal0 = monotonic_ns();
    volatile uint64_t csink = 0ULL;
    for (int i = 0; i < 64; ++i) {
        csink ^= monotonic_ns();
    }
    uint64_t cal1 = monotonic_ns();
    uint64_t clk_ovh = (cal1 > cal0) ? ((cal1 - cal0) / 64U) : 0ULL;
    (void)csink;

    /* Fixed stack sample buffer (up to 2048 evenly spaced samples; zero malloc) */
    uint64_t samples[2048];
    uint32_t n_samples = 0U;
    uint32_t stride = (iterations > 2048U) ? (iterations / 2048U) : 1U;

    uint64_t t_start = monotonic_ns();
    for (uint32_t i = 0; i < iterations; ++i) {
        if ((i % stride) == 0U && n_samples < 2048U) {
            uint64_t s0 = monotonic_ns();
            hw_id_verdict_t v = hw_id_check_sendmsg(eng, pid, start_time_ns, cgroup_id, sock_cookie, 0U, 256U);
            uint64_t s1 = monotonic_ns();
            sink ^= (uint32_t)v.action + v.reason;
            uint64_t dt = (s1 > s0) ? (s1 - s0) : 1ULL;
            samples[n_samples++] = (dt > clk_ovh) ? (dt - clk_ovh) : 1ULL;
        } else {
            hw_id_verdict_t v = hw_id_check_sendmsg(eng, pid, start_time_ns, cgroup_id, sock_cookie, 0U, 256U);
            sink ^= (uint32_t)v.action + v.reason;
        }
    }
    uint64_t t_end = monotonic_ns();
    (void)sink;

    if (n_samples > 0U) {
        heapsort_u64(samples, n_samples);
        if (p50_ns) *p50_ns = samples[(n_samples * 50U) / 100U];
        if (p95_ns) *p95_ns = samples[(n_samples * 95U) / 100U];
        if (p99_ns) *p99_ns = samples[(n_samples * 99U) / 100U];
    } else {
        if (p50_ns) *p50_ns = 0ULL;
        if (p95_ns) *p95_ns = 0ULL;
        if (p99_ns) *p99_ns = 0ULL;
    }

    uint64_t total_ns = (t_end > t_start) ? (t_end - t_start) : 1ULL;
    return ((double)iterations * 1e9) / (double)total_ns;
}

/* =========================================================================
 * Enum Name Helpers
 * ========================================================================= */

const char *hw_id_action_name(uint8_t action) {
    switch ((hw_id_action_t)action) {
        case HW_ID_ACTION_ALLOW:          return "ALLOW";
        case HW_ID_ACTION_DENY:           return "DENY";
        case HW_ID_ACTION_SEVER_FLOW:     return "SEVER_FLOW";
        case HW_ID_ACTION_ALERT_LOCKDOWN: return "ALERT_LOCKDOWN";
        default:                          return "UNKNOWN";
    }
}

const char *hw_id_reason_name(uint32_t reason) {
    switch ((hw_id_reason_t)reason) {
        case HW_ID_REASON_OK:                         return "OK";
        case HW_ID_REASON_LOOPBACK_DEBUG_EXEMPT:      return "LOOPBACK_DEBUG_EXEMPT";
        case HW_ID_REASON_SCM_RIGHTS_ALLOWED_SYSTEMD: return "SCM_RIGHTS_ALLOWED_SYSTEMD";
        case HW_ID_REASON_SCM_RIGHTS_ALLOWED_FAMILY:  return "SCM_RIGHTS_ALLOWED_FAMILY";
        case HW_ID_REASON_REUSEPORT_ALLOWED:          return "REUSEPORT_ALLOWED";
        case HW_ID_REASON_UNKNOWN_TASK:               return "UNKNOWN_TASK";
        case HW_ID_REASON_UNKNOWN_SOCKET:             return "UNKNOWN_SOCKET";
        case HW_ID_REASON_PID_REUSE_MISMATCH:         return "PID_REUSE_MISMATCH";
        case HW_ID_REASON_OWNER_MISMATCH:             return "OWNER_MISMATCH";
        case HW_ID_REASON_CGROUP_MISMATCH:            return "CGROUP_MISMATCH";
        case HW_ID_REASON_SOCKET_REVOKED:             return "SOCKET_REVOKED";
        case HW_ID_REASON_EPOCH_STALE_REVOKED:        return "EPOCH_STALE_REVOKED";
        case HW_ID_REASON_OFFLINE_CAP_VIOLATION:      return "OFFLINE_CAP_VIOLATION";
        case HW_ID_REASON_PORT_IN_USE:                return "PORT_IN_USE";
        case HW_ID_REASON_REUSEPORT_HIJACK:           return "REUSEPORT_HIJACK";
        case HW_ID_REASON_SENSITIVE_SPLICE:           return "SENSITIVE_SPLICE";
        case HW_ID_REASON_TABLE_FULL:                 return "TABLE_FULL";
        case HW_ID_REASON_TAINT_MEMFD:                return "TAINT_MEMFD";
        case HW_ID_REASON_TAINT_LD_PRELOAD:           return "TAINT_LD_PRELOAD";
        case HW_ID_REASON_TAINT_PTRACE:               return "TAINT_PTRACE";
        case HW_ID_REASON_TAINT_UNPACKAGED:           return "TAINT_UNPACKAGED";
        case HW_ID_REASON_TAINT_DOWNLOADS:            return "TAINT_DOWNLOADS";
        case HW_ID_REASON_SCM_RIGHTS_UNTRUSTED:       return "SCM_RIGHTS_UNTRUSTED";
        case HW_ID_REASON_TAINT_PRIV_ESC:             return "TAINT_PRIV_ESC";
        case HW_ID_REASON_TAINT_RAW_SOCK:             return "TAINT_RAW_SOCK";
        case HW_ID_REASON_TAINT_STDIN_IS_SOCK:        return "TAINT_STDIN_IS_SOCK";
        case HW_ID_REASON_TAINT_DELETED_EXE:          return "TAINT_DELETED_EXE";
        case HW_ID_REASON_TAINT_ENV_INJECT:           return "TAINT_ENV_INJECT";
        case HW_ID_REASON_TAINT_ANON_EXEC_MMAP:       return "TAINT_ANON_EXEC_MMAP";
        case HW_ID_REASON_TAINT_UNVERIFIED_SCRIPT:    return "TAINT_UNVERIFIED_SCRIPT";
        case HW_ID_REASON_TAINT_BPF_TAMPER:           return "TAINT_BPF_TAMPER";
        case HW_ID_REASON_LINEAGE_TAINTED:            return "LINEAGE_TAINTED";
        case HW_ID_REASON_PROVENANCE_TIER3_DENIED:    return "PROVENANCE_TIER3_DENIED";
        case HW_ID_REASON_NONIP_AF_PACKET_DENIED:     return "NONIP_AF_PACKET_DENIED";
        case HW_ID_REASON_NONIP_AF_XDP_DENIED:        return "NONIP_AF_XDP_DENIED";
        case HW_ID_REASON_NONIP_SOCK_RAW_DENIED:      return "NONIP_SOCK_RAW_DENIED";
        case HW_ID_REASON_NONIP_AF_VSOCK_DENIED:      return "NONIP_AF_VSOCK_DENIED";
        case HW_ID_REASON_NONIP_AF_BLUETOOTH_DENIED:  return "NONIP_AF_BLUETOOTH_DENIED";
        case HW_ID_REASON_NETLINK_NETFILTER_DENIED:   return "NETLINK_NETFILTER_DENIED";
        case HW_ID_REASON_NETLINK_DENIED:             return "NETLINK_DENIED";
        case HW_ID_REASON_NONIP_OTHER_DENIED:         return "NONIP_OTHER_DENIED";
        case HW_ID_REASON_ENCAP_DENIED:               return "ENCAP_DENIED";
        case HW_ID_REASON_CROSSVIEW_GHOST_FLOW:       return "CROSSVIEW_GHOST_FLOW";
        case HW_ID_REASON_CROSSVIEW_LSM_UNHOOK:       return "CROSSVIEW_LSM_UNHOOK";
        case HW_ID_REASON_CROSSVIEW_XDP_DETACH:       return "CROSSVIEW_XDP_DETACH";
        case HW_ID_REASON_BPF_PROG_LOAD_DENIED:       return "BPF_PROG_LOAD_DENIED";
        case HW_ID_REASON_NFT_TABLE_TAMPER:           return "NFT_TABLE_TAMPER";
        default:                                      return "UNKNOWN_REASON";
    }
}
