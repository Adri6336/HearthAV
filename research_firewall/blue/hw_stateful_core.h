/*
 * HearthWall Pillar A — Deterministic C11 Stateful Packet & Anti-Desync Engine
 * (HearthAV Research Branch 3, Cycle 2: Hypotheses H1 & H2)
 *
 * Design guarantees:
 *   - Fixed-slab O(1) arena <= 16 MiB total; ZERO malloc/free in hw_process_packet().
 *   - 65,536-slot 4-way set-associative SipHash-2-4 keyed flow table (192 B/entry).
 *   - 2,048-slot bounded IPv4/IPv6 fragment reassembly table (RFC 1858/5722/6946/8200).
 *   - Strict RFC 793/5961/7323 11-state TCP FSM + Linux-coherent byte/hash overlap trap.
 *   - Priority-pinned bucket eviction (never evicts tier >= 2 for tier 0/1 flood).
 *   - Stateless SipHash-2-4 SYN-cookie overflow shield (0 slots allocated during flood).
 */

#ifndef HW_STATEFUL_CORE_H
#define HW_STATEFUL_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Direction values (low bit = direction; bit 7 optionally flags L2 Ethernet frame) */
#define HW_DIR_INGRESS          0U
#define HW_DIR_EGRESS           1U
#define HW_DIR_FLAG_ETHERNET    0x80U

/* Flow priority tiers (strictly ordered 0..3) */
typedef enum hw_prio {
    HW_PRIO_SYN_UNVERIFIED = 0, /* Half-open SYNs / unverified handshakes */
    HW_PRIO_NEW_UDP        = 1, /* Unconfirmed unidirectional UDP / ICMP */
    HW_PRIO_ESTABLISHED    = 2, /* Established 3-way TCP / bidirectional UDP */
    HW_PRIO_PINNED         = 3, /* Pinned critical or active-monitored flows */
} hw_prio_t;

/* 11-state RFC 793 TCP FSM */
typedef enum hw_tcp_state {
    HW_TCP_CLOSED      = 0,
    HW_TCP_LISTEN      = 1,
    HW_TCP_SYN_SENT    = 2,
    HW_TCP_SYN_RECV    = 3,
    HW_TCP_ESTABLISHED = 4,
    HW_TCP_FIN_WAIT_1  = 5,
    HW_TCP_FIN_WAIT_2  = 6,
    HW_TCP_CLOSE_WAIT  = 7,
    HW_TCP_CLOSING     = 8,
    HW_TCP_LAST_ACK    = 9,
    HW_TCP_TIME_WAIT   = 10,
} hw_tcp_state_t;

/* Verdict actions */
typedef enum hw_action {
    HW_ACT_PASS                 = 0,
    HW_ACT_DROP                 = 1,
    HW_ACT_SYN_COOKIE_CHALLENGE = 2,
} hw_action_t;

/* Verdict flags (bitmask in hw_verdict_t.vflags) */
#define HW_VFLAG_REASSEMBLED     (1U << 0)
#define HW_VFLAG_FRAG_INCOMPLETE (1U << 1)
#define HW_VFLAG_BENIGN_RETRANS  (1U << 2)
#define HW_VFLAG_SYNCOOKIE_MODE  (1U << 3)
#define HW_VFLAG_IPV4_MAPPED_V6  (1U << 4)
#define HW_VFLAG_PINNED          (1U << 5)

/* Engine configuration flags */
#define HW_CFG_STRICT_IP_CSUM    (1U << 0) /* Verify IPv4 header checksum (default ON) */
#define HW_CFG_STRICT_L4_CSUM    (1U << 1) /* Verify TCP/UDP/ICMP checksum (default ON) */
#define HW_CFG_DROP_ATOMIC_FRAG  (1U << 2) /* Drop RFC 6946/8200 IPv6 atomic fragments (default ON) */
#define HW_CFG_FORCE_SYNCOOKIE   (1U << 3) /* Force stateless SYN-cookie mode (default OFF) */
#define HW_CFG_DROP_V4MAPPED_V6  (1U << 4) /* Drop RFC 4038 IPv4-mapped IPv6 on wire (default ON) */
#define HW_CFG_DEFAULT           (HW_CFG_STRICT_IP_CSUM | HW_CFG_STRICT_L4_CSUM | HW_CFG_DROP_ATOMIC_FRAG | HW_CFG_DROP_V4MAPPED_V6)

/* Detailed verdict reason codes */
typedef enum hw_reason {
    HW_REASON_OK                     = 0,
    HW_REASON_BENIGN_RETRANS         = 1,
    HW_REASON_FRAG_BUFFERED          = 2,
    HW_REASON_SYNCOOKIE_CHALLENGE    = 3,
    HW_REASON_SYNCOOKIE_PROMOTED     = 4,

    /* L3 IPv4 / IPv6 & Fragmentation Drops */
    HW_REASON_IP_TRUNCATED           = 100,
    HW_REASON_IP_BAD_VERSION         = 101,
    HW_REASON_IP_BAD_IHL             = 102,
    HW_REASON_IP_BAD_LEN             = 103,
    HW_REASON_IP_BAD_CHECKSUM        = 104,
    HW_REASON_IP_BAD_TTL             = 105,
    HW_REASON_FRAG_TINY              = 110,
    HW_REASON_FRAG_OVERLAP           = 111,
    HW_REASON_FRAG_TOO_MANY          = 112,
    HW_REASON_FRAG_OVERSIZE          = 113,
    HW_REASON_FRAG_MALFORMED         = 114,
    HW_REASON_FRAG_POISONED          = 115,
    HW_REASON_FRAG_TABLE_FULL        = 116,
    HW_REASON_IPV6_RH0               = 120,
    HW_REASON_IPV6_EXT_TOO_DEEP      = 121,
    HW_REASON_IPV6_EXT_LOOP          = 122,
    HW_REASON_IPV6_EXT_ORDER         = 123,
    HW_REASON_IPV6_EXT_MALFORMED     = 124,
    HW_REASON_IPV6_ATOMIC_FRAG       = 125,
    HW_REASON_IPV6_PAD_ABUSE         = 126,
    HW_REASON_IPV6_V4MAPPED          = 127,

    /* L4 TCP Drops */
    HW_REASON_TCP_BAD_OFFSET         = 200,
    HW_REASON_TCP_BAD_PORT           = 201,
    HW_REASON_TCP_BAD_CHECKSUM       = 202,
    HW_REASON_TCP_BAD_FLAGS          = 203,
    HW_REASON_TCP_BAD_OPTIONS        = 204,
    HW_REASON_TCP_SYN_DATA           = 205,
    HW_REASON_TCP_NO_STATE           = 206,
    HW_REASON_TCP_STATE_VIOLATION    = 207,
    HW_REASON_TCP_BAD_ACK            = 208,
    HW_REASON_TCP_OUT_OF_WINDOW      = 209,
    HW_REASON_TCP_PAWS_FAIL          = 210,
    HW_REASON_RFC5961_RST_INJECT     = 211,
    HW_REASON_RFC5961_SYN_INJECT     = 212,
    HW_REASON_TCP_OVERLAP_CONFLICT   = 213,
    HW_REASON_TTL_CHAFF              = 214,
    HW_REASON_TCP_MD5_CHAFF          = 215,
    HW_REASON_TCP_ZWP_ABUSE          = 216,
    HW_REASON_TCP_DESYNC             = 217,
    HW_REASON_SYNCOOKIE_INVALID      = 218,

    /* L4 UDP / ICMP / Table Pressure Drops */
    HW_REASON_UDP_BAD_LEN            = 300,
    HW_REASON_UDP_BAD_PORT           = 301,
    HW_REASON_UDP_BAD_CHECKSUM       = 302,
    HW_REASON_ICMP_BAD_LEN           = 310,
    HW_REASON_ICMP_BAD_CHECKSUM      = 311,
    HW_REASON_ICMP_REDIRECT          = 312,
    HW_REASON_ICMP_OVERSIZED         = 313,
    HW_REASON_ICMP_UNSOLICITED_ERR   = 314,
    HW_REASON_ICMP_INVALID           = 315,
    HW_REASON_TABLE_PRESSURE         = 320,
} hw_reason_t;

/* Per-packet verdict returned by hw_process_packet() */
typedef struct hw_verdict {
    uint8_t  action;      /* hw_action_t */
    uint8_t  tcp_state;   /* hw_tcp_state_t */
    uint8_t  prio_tier;   /* hw_prio_t */
    uint8_t  vflags;      /* HW_VFLAG_* bitmask */
    uint16_t reason;      /* hw_reason_t */
    uint16_t reserved;
    uint32_t cookie_seq;  /* Computed cookie ISN when action == HW_ACT_SYN_COOKIE_CHALLENGE */
    uint32_t flow_idx;    /* Flow slot index (0..65535) or UINT32_MAX */
    uint64_t flow_hash;   /* 64-bit SipHash-2-4 canonical 5-tuple hash */
} hw_verdict_t;

/* Engine telemetry & verification statistics */
typedef struct hw_stats {
    uint64_t pkts_total;
    uint64_t pkts_passed;
    uint64_t pkts_dropped;
    uint64_t pkts_syn_cookie_challenge;
    uint64_t flows_active;
    uint64_t flows_created;
    uint64_t flows_evicted_low_prio;
    uint64_t flows_evicted_high_prio;
    uint64_t flows_pinned_active;
    uint64_t syn_unverified_active;
    uint64_t syncookies_issued;
    uint64_t syncookies_validated;
    uint64_t syncookies_rejected;
    uint64_t frags_received;
    uint64_t frags_reassembled;
    uint64_t frags_dropped_overlap;
    uint64_t frags_dropped_tiny;
    uint64_t frags_dropped_other;
    uint64_t ipv6_ext_dropped;
    uint64_t tcp_bad_checksum;
    uint64_t tcp_bad_flags;
    uint64_t tcp_overlap_conflicts;
    uint64_t tcp_benign_retrans;
    uint64_t tcp_rfc5961_rst_blocked;
    uint64_t tcp_paws_failed;
    uint64_t tcp_ttl_chaff;
    uint64_t tcp_md5_chaff;
    uint64_t table_pressure_drops;
    uint64_t slab_bytes;
} hw_stats_t;

/* Opaque engine handle (fixed-slab <= 16 MiB) */
typedef struct hw_engine hw_engine_t;

/* Lifecycle */
hw_engine_t *hw_engine_create(uint64_t seed_lo, uint64_t seed_hi);
void         hw_engine_destroy(hw_engine_t *eng);
void         hw_engine_set_config(hw_engine_t *eng, uint32_t cfg_flags);

/* Hot-path packet processing (strictly ZERO malloc/free) */
hw_verdict_t hw_process_packet(hw_engine_t *eng,
                               const uint8_t *pkt,
                               uint32_t len,
                               uint64_t now_ns,
                               uint8_t dir,
                               uint8_t pin_priority);

/* Telemetry & introspection */
void   hw_engine_stats(const hw_engine_t *eng, hw_stats_t *out);
size_t hw_engine_slab_bytes(void);
size_t hw_flow_entry_bytes(void);

/* Native wire-speed batch benchmark (returns Mpps; fills p50/p95/p99 in ns) */
double hw_bench_batch(hw_engine_t *eng,
                      const uint8_t *flat_pkts,
                      const uint32_t *offsets,
                      const uint32_t *lens,
                      const uint8_t *dirs,
                      uint32_t count,
                      uint64_t *p50_ns,
                      uint64_t *p95_ns,
                      uint64_t *p99_ns);

/* Cryptographic SipHash-2-4 primitive & enum helpers */
uint64_t    hw_siphash24(uint64_t k0, uint64_t k1, const uint8_t *data, size_t len);
const char *hw_action_name(uint8_t action);
const char *hw_reason_name(uint16_t reason);

#ifdef __cplusplus
}
#endif

#endif /* HW_STATEFUL_CORE_H */
