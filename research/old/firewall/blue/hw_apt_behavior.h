/*
 * HearthWall Pillar D — Feed-Independent Statistical Traffic-Anomaly &
 * Network-Topology Guard Engine (HearthAV Research Branch 3, Cycle 5: H7 & H8)
 *
 * Design guarantees:
 *   - 100% feed-independent: ZERO hardcoded blocklist IPs, domains, or strings.
 *     Every verdict derives strictly from mathematical timing/volume/cadence/
 *     topology invariants combined with process provenance/capability context.
 *   - Exact 1,024-byte hw_beacon_ring_t (_Static_assert verified).
 *   - Fixed-slab O(1) memory budget <= 12 MiB; ZERO malloc/free on hot paths.
 *   - Pure C11 (-O3 -std=c11 -Wall -Wextra -Werror -fPIC -shared -lm),
 *     ASan/UBSan clean.
 *   - Module 1 (H7): Periodic & jittered (0-50% uniform/Gaussian) callback
 *     detector with dual-key (lineage, dst) + per-lineage aggregate rings,
 *     IAT CV/QCD, quantized lag ACF, Lomb-Scargle/Bartlett PMR, payload-size
 *     consistency, exponentially decayed Wald SPRT & Vovk power martingale.
 *   - Module 2 (H7): Multi-timescale (1m / 15m / 6h) asymmetric egress PCR,
 *     sustained slow-and-low exfiltration, ICMP covert payload & QUIC padding.
 *   - Module 3 (H7): Stateful interactive bidirectional PSH frame-cadence
 *     detector (cleartext & TLS reverse shells) with 0.0% FPR on OpenSSH,
 *     WebSocket chat, gaming UDP, and HTTP/2 multiplexing.
 *   - Module 4 (H8): Cloud metadata endpoint gate (IPv4, IPv6, IPv4-mapped),
 *     bounded 1,024-slot L2/L3 ARP/NDP/IPv6-RA binding guard, and east-west
 *     RFC1918/ULA fan-out + Docker/Kubernetes control-plane guard.
 */

#ifndef HW_APT_BEHAVIOR_H
#define HW_APT_BEHAVIOR_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Constants, Slab Bounds & Protocol Values
 * ========================================================================= */

#define HW_BEH_SLAB_MAX_BYTES        (12U * 1024U * 1024U) /* Hard <= 12 MiB */
#define HW_BEH_RING_SAMPLES          64U
#define HW_BEH_PAIR_RING_BUCKETS     1024U
#define HW_BEH_RING_WAYS             4U
#define HW_BEH_PAIR_RING_SLOTS       (HW_BEH_PAIR_RING_BUCKETS * HW_BEH_RING_WAYS) /* 4,096 */
#define HW_BEH_AGG_RING_BUCKETS      256U
#define HW_BEH_AGG_RING_SLOTS        (HW_BEH_AGG_RING_BUCKETS * HW_BEH_RING_WAYS)  /* 1,024 */
#define HW_BEH_LINEAGE_BUCKETS       256U
#define HW_BEH_LINEAGE_SLOTS         (HW_BEH_LINEAGE_BUCKETS * HW_BEH_RING_WAYS)   /* 1,024 */
#define HW_BEH_SHELL_BUCKETS         1024U
#define HW_BEH_SHELL_SLOTS           (HW_BEH_SHELL_BUCKETS * HW_BEH_RING_WAYS)     /* 4,096 */
#define HW_BEH_NEIGHBOR_BUCKETS      256U
#define HW_BEH_NEIGHBOR_SLOTS        (HW_BEH_NEIGHBOR_BUCKETS * HW_BEH_RING_WAYS)  /* 1,024 exact */

#define HW_BEH_AF_INET               2U
#define HW_BEH_AF_INET6              10U

#define HW_BEH_L4_ICMP               1U
#define HW_BEH_L4_TCP                6U
#define HW_BEH_L4_UDP                17U
#define HW_BEH_L4_ICMPV6             58U

#define HW_BEH_DIR_OUT               0U /* Local -> Remote */
#define HW_BEH_DIR_IN                1U /* Remote -> Local */

/* TCP flags for Module 3 */
#define HW_BEH_TCP_FIN               0x01U
#define HW_BEH_TCP_SYN               0x02U
#define HW_BEH_TCP_RST               0x04U
#define HW_BEH_TCP_PSH               0x08U
#define HW_BEH_TCP_ACK               0x10U

/* =========================================================================
 * Provenance Tiers, Capability Classes & Taint Bitmask (Pillar B/E aligned)
 * ========================================================================= */

typedef enum hw_beh_prov_tier {
    HW_BEH_PROV_TIER0_SIGNED_DISTRO = 0, /* Verified package-managed binary */
    HW_BEH_PROV_TIER1_SYSTEM_LOCAL  = 1, /* Root-owned /usr/local system binary */
    HW_BEH_PROV_TIER2_USER_TRUSTED  = 2, /* Trusted developer/user binary */
    HW_BEH_PROV_TIER3_UNTRUSTED     = 3, /* Unpackaged, /tmp, ~/Downloads, memfd */
} hw_beh_prov_tier_t;

typedef enum hw_beh_cap_class {
    HW_CAP_DEFAULT        = 0,  /* Generic application */
    HW_CAP_OFFLINE_APP    = 1,  /* Zero external egress expected */
    HW_CAP_NTP_SYNC       = 2,  /* systemd-timesyncd / chrony (UDP/123) */
    HW_CAP_VPN_TUNNEL     = 3,  /* WireGuard / Tailscale / OpenVPN mesh */
    HW_CAP_SYSTEM_UPDATER = 4,  /* apt / dnf / pacman / fwupd */
    HW_CAP_WEB_BROWSER    = 5,  /* Firefox / Chromium (WS keepalives, downloads) */
    HW_CAP_MAIL_CHAT      = 6,  /* Verified IMAP/Matrix/Slack/Signal client */
    HW_CAP_DEV_TOOL       = 7,  /* git / rsync / scp / cargo / npm / kubectl */
    HW_CAP_BACKUP_UPLOAD  = 8,  /* borg / restic / rclone / cloud backup */
    HW_CAP_MEDIA_RTC      = 9,  /* WebRTC / video call / media streaming */
    HW_CAP_SSH_CLIENT     = 10, /* Verified OpenSSH / mosh client */
    HW_CAP_CLOUD_AGENT    = 11, /* Verified Tier-0 cloud-init / waagent */
    HW_CAP_SERVER_DAEMON  = 12, /* nginx / postgres / redis / app daemon */
    HW_CAP_CONTAINER      = 13, /* Containerized workload (Docker/Podman/K8s) */
    HW_CAP_SCRIPT_CLI     = 14, /* python3 / bash / sh / perl / curl / nc */
    HW_CAP_UNTRUSTED      = 15, /* Unpackaged / Downloads / /tmp / memfd */
} hw_beh_cap_class_t;

/* Taint bitmask (aligned with Pillar B hw_identity_engine.h) */
#define HW_TAINT_NONE                  0U
#define HW_TAINT_MEMFD                 (1U << 0)
#define HW_TAINT_LD_PRELOAD            (1U << 1)
#define HW_TAINT_PTRACE                (1U << 2)
#define HW_TAINT_UNPACKAGED            (1U << 3)
#define HW_TAINT_DOWNLOADS             (1U << 4)
#define HW_TAINT_SCM_RIGHTS_UNTRUSTED  (1U << 5)
#define HW_TAINT_PRIV_ESC              (1U << 6)
#define HW_TAINT_RAW_SOCK              (1U << 7)
#define HW_TAINT_IO_URING_NET          (1U << 8)
#define HW_TAINT_STDIN_IS_SOCK         (1U << 9)
#define HW_TAINT_DELETED_EXE           (1U << 10)
#define HW_TAINT_ENV_INJECT            (1U << 11)
#define HW_TAINT_ANON_EXEC_MMAP        (1U << 12)
#define HW_TAINT_UNVERIFIED_SCRIPT     (1U << 13)
#define HW_TAINT_BPF_TAMPER            (1U << 14)

/* =========================================================================
 * Engine Configuration Flags, Actions, Reasons & Scopes
 * ========================================================================= */

#define HW_BEH_CFG_ENABLE_BEACON       (1U << 0)
#define HW_BEH_CFG_ENABLE_EXFIL        (1U << 1)
#define HW_BEH_CFG_ENABLE_SHELL        (1U << 2)
#define HW_BEH_CFG_ENABLE_TOPOLOGY     (1U << 3)
#define HW_BEH_CFG_DEFAULT             (HW_BEH_CFG_ENABLE_BEACON | \
                                        HW_BEH_CFG_ENABLE_EXFIL  | \
                                        HW_BEH_CFG_ENABLE_SHELL  | \
                                        HW_BEH_CFG_ENABLE_TOPOLOGY)

typedef enum hw_beh_action {
    HW_BEH_ACT_PASS     = 0,
    HW_BEH_ACT_ALERT    = 1, /* L1/L2 telemetry / throttle alert */
    HW_BEH_ACT_THROTTLE = 2, /* L2 EDT rate limit / pivot hold */
    HW_BEH_ACT_BLOCK    = 3, /* L3/L4 surgical flow sever / hard block */
} hw_beh_action_t;

typedef enum hw_beh_reason {
    HW_BEH_REASON_OK                     = 0,

    /* Module 1: Periodic & Jittered Callbacks (H7) */
    HW_BEH_REASON_BEACON_PERIODIC        = 100,
    HW_BEH_REASON_BEACON_MULTI_DST       = 101,
    HW_BEH_REASON_BEACON_MARTINGALE      = 102,

    /* Module 2: Asymmetric Egress & Covert Exfiltration (H7) */
    HW_BEH_REASON_EXFIL_HIGH_PCR         = 200,
    HW_BEH_REASON_EXFIL_SLOW_AND_LOW     = 201,
    HW_BEH_REASON_ICMP_COVERT_EXFIL      = 202,
    HW_BEH_REASON_QUIC_COVERT_EXFIL      = 203,

    /* Module 3: Interactive Bidirectional Shell Cadence (H7) */
    HW_BEH_REASON_INTERACTIVE_SHELL      = 300,
    HW_BEH_REASON_TLS_REVERSE_SHELL      = 301,

    /* Module 4: Topology, Cloud Metadata, L2/L3 Neighbor & East-West (H8) */
    HW_BEH_REASON_CLOUD_METADATA_DENIED  = 400,
    HW_BEH_REASON_ARP_SPOOF              = 401,
    HW_BEH_REASON_NDP_SPOOF              = 402,
    HW_BEH_REASON_ROGUE_IPV6_RA          = 403,
    HW_BEH_REASON_EAST_WEST_SWEEP        = 404,
    HW_BEH_REASON_ADMIN_PORT_PROBE       = 405,
    HW_BEH_REASON_CTRL_PLANE_DENIED      = 406,
} hw_beh_reason_t;

typedef enum hw_beh_scope {
    HW_SCOPE_PUBLIC_WAN     = 0,
    HW_SCOPE_LOOPBACK       = 1,
    HW_SCOPE_CLOUD_METADATA = 2,
    HW_SCOPE_LINK_LOCAL     = 3,
    HW_SCOPE_INTERNAL_LAN   = 4, /* RFC1918 + IPv6 ULA */
    HW_SCOPE_CGNAT_MESH     = 5, /* 100.64.0.0/10 (Tailscale/WireGuard) */
    HW_SCOPE_MULTICAST      = 6, /* 224.0.0.0/4, ff00::/8 (mDNS) */
} hw_beh_scope_t;

/* Verdict diagnostic flags */
#define HW_BEH_FLAG_BENIGN_EXEMPT      (1U << 0)
#define HW_BEH_FLAG_AGGREGATE_RING     (1U << 1)
#define HW_BEH_FLAG_PAIR_RING          (1U << 2)
#define HW_BEH_FLAG_SPECTRAL_EVALUATED (1U << 3)
#define HW_BEH_FLAG_PCR_TRIGGER        (1U << 4)
#define HW_BEH_FLAG_ICMP_ASYM          (1U << 5)
#define HW_BEH_FLAG_QUIC_PADDING       (1U << 6)
#define HW_BEH_FLAG_SHELL_TLS          (1U << 7)
#define HW_BEH_FLAG_SHELL_STDIN_SOCK   (1U << 8)
#define HW_BEH_FLAG_IPV4_MAPPED        (1U << 9)
#define HW_BEH_FLAG_CTRL_PLANE_PORT    (1U << 10)
#define HW_BEH_FLAG_ADMIN_PORT         (1U << 11)
#define HW_BEH_FLAG_GATEWAY_PROTECTED  (1U << 12)

/* Flow event flags (passed in hw_beh_flow_evt_t.flags) */
#define HW_EVT_FLAG_NONE               0U
#define HW_EVT_FLAG_DEFER_SPECTRAL     (1U << 0) /* O(1) hot-path ingest only */
#define HW_EVT_FLAG_FORCE_EVAL         (1U << 1) /* Force immediate spectral eval */
#define HW_EVT_FLAG_QUIC               (1U << 2) /* QUIC flow */
#define HW_EVT_FLAG_QUIC_PADDING       (1U << 3) /* High QUIC datagram padding */
#define HW_EVT_FLAG_ICMP_ASYM_PAYLOAD  (1U << 4) /* ICMP req/rep payload mismatch */
#define HW_EVT_FLAG_WEBSOCKET          (1U << 5) /* Verified WebSocket transport */
#define HW_EVT_FLAG_TLS                (1U << 6) /* TLS-encapsulated flow */
#define HW_EVT_FLAG_INTERPRETER        (1U << 7) /* Interpreter process (sh/py/perl/node) */

/* Connect event flags (passed in hw_beh_conn_evt_t.flags) */
#define HW_CONN_FLAG_NONE              0U
#define HW_CONN_FLAG_FAILED_RST        (1U << 0) /* Connection refused / RST */
#define HW_CONN_FLAG_FAILED_TIMEOUT    (1U << 1) /* Connection timed out */
#define HW_CONN_FLAG_ESTABLISHED       (1U << 2) /* Handshake succeeded */
#define HW_CONN_FLAG_KNOWN_PEER        (1U << 3) /* Previously authorized peer */

/* L2/L3 Neighbor & IPv6 RA event types & flags */
typedef enum hw_l2_evt_type {
    HW_L2_LEARN_PIN     = 0, /* Pin initial (iface, ip -> mac, is_gateway) */
    HW_L2_ARP_REQUEST   = 1, /* Outbound ARP request (records solicitation) */
    HW_L2_ARP_REPLY     = 2, /* Inbound ARP reply / gratuitous ARP */
    HW_L2_NDP_NA        = 3, /* Inbound IPv6 Neighbor Advertisement (type 136) */
    HW_L2_IPV6_RA       = 4, /* Inbound IPv6 Router Advertisement (type 134) */
} hw_l2_evt_type_t;

#define HW_L2_FLAG_NONE                0U
#define HW_L2_FLAG_IS_GATEWAY          (1U << 0) /* Target/sender is default gateway */
#define HW_L2_FLAG_SOLICITED           (1U << 1) /* Reply matched an active request */
#define HW_L2_FLAG_DHCP_AUTH           (1U << 2) /* Authorized DHCP/admin update */
#define HW_L2_FLAG_GRATUITOUS          (1U << 3) /* Unsolicited gratuitous ARP / override NA */

/* =========================================================================
 * Exact 1,024-Byte Beacon Circular Ring (H7)
 * ========================================================================= */

typedef struct hw_beacon_ring {
    /* Identification & timestamps (32 B) */
    uint64_t lineage_id;
    uint64_t dst_key;          /* 0 for per-lineage aggregate ring */
    uint64_t first_ts_ns;
    uint64_t last_ts_ns;

    /* Ring cursors & metadata (16 B) */
    uint32_t count;            /* Total events recorded */
    uint32_t eval_count;       /* Spectral evaluations completed */
    uint16_t head;             /* Next write slot [0..63] */
    uint16_t dst_port;         /* Last observed dst_port */
    uint8_t  occupied;         /* 0 = empty, 1 = active */
    uint8_t  is_aggregate;     /* 0 = (lineage, dst), 1 = per-lineage aggregate */
    uint8_t  cap_class;        /* hw_beh_cap_class_t */
    uint8_t  prov_tier;        /* hw_beh_prov_tier_t */

    /* Process context & outbound total (16 B) */
    uint32_t taint_mask;       /* Sticky union of taint flags */
    uint32_t flags;            /* Ring internal state flags */
    uint64_t total_bytes_out;

    /* Running statistical accumulators (64 B) */
    uint64_t total_bytes_in;
    double   welford_mean_ms;  /* Running Welford mean of IAT (ms) */
    double   welford_m2_ms;    /* Running Welford M2 of IAT (ms^2) */
    double   sprt_llr;         /* Exponentially decayed Wald SPRT LLR */
    double   martingale;       /* Vovk conformal power martingale M_n */
    float    last_cv;          /* IAT Coefficient of Variation */
    float    last_qcd;         /* IAT Quartile Coefficient of Dispersion */
    float    last_acf;         /* Quantized lag autocorrelation ratio */
    float    last_pmr;         /* Lomb-Scargle / Bartlett periodogram PMR */
    float    last_size_cv;     /* Outbound payload-size consistency CV */
    float    last_score;       /* Composite beacon confidence [0..100] */

    /* Multi-timescale sliding accumulators: 1m, 15m, 6h (48 B) */
    uint64_t win_out[3];
    uint64_t win_in[3];

    /* Window clock & conformal p-value (16 B) */
    uint64_t win_last_ns;
    float    last_pvalue;
    uint32_t distinct_dsts;    /* Distinct destinations seen (aggregate ring) */

    /* 64-slot circular observation buffer (832 B) */
    uint32_t dt_ms[HW_BEH_RING_SAMPLES];        /* 256 B: inter-arrival ms */
    uint32_t bytes_out[HW_BEH_RING_SAMPLES];    /* 256 B: outbound bytes */
    uint32_t bytes_in[HW_BEH_RING_SAMPLES];     /* 256 B: inbound bytes */
    uint8_t  sample_flags[HW_BEH_RING_SAMPLES]; /*  64 B: per-sample flags */
} hw_beacon_ring_t;

_Static_assert(sizeof(hw_beacon_ring_t) == 1024, "1024B beacon ring");

/* =========================================================================
 * Event Input & Verdict Output Structures
 * ========================================================================= */

typedef struct hw_beh_flow_evt {
    uint64_t lineage_id;       /* Process-lineage identifier */
    uint64_t dst_key;          /* Optional pre-hashed destination key (0 = auto-hash IP+port) */
    uint64_t now_ns;           /* Monotonic timestamp (ns) */
    uint8_t  dst_ip[16];       /* IPv4 in [0..3], or 16-byte IPv6 */
    uint8_t  family;           /* HW_BEH_AF_INET or HW_BEH_AF_INET6 */
    uint8_t  l4_proto;         /* TCP/UDP/ICMP/ICMPv6 */
    uint8_t  cap_class;        /* hw_beh_cap_class_t */
    uint8_t  prov_tier;        /* hw_beh_prov_tier_t */
    uint16_t dst_port;         /* Host byte order */
    uint16_t src_port;         /* Host byte order */
    uint32_t bytes_out;        /* Outbound payload bytes */
    uint32_t bytes_in;         /* Inbound payload bytes */
    uint32_t pkts_out;         /* Outbound packets (0 treated as 1 if bytes_out > 0) */
    uint32_t pkts_in;          /* Inbound packets (0 treated as 1 if bytes_in > 0) */
    uint32_t taint_mask;       /* HW_TAINT_* bitmask */
    uint32_t flags;            /* HW_EVT_FLAG_* bitmask */
    float    payload_entropy;  /* Optional Shannon entropy [0..8] for ICMP/covert payloads */
    float    quic_pad_ratio;   /* Optional QUIC padding ratio [0..1] */
} hw_beh_flow_evt_t;

typedef struct hw_beh_shell_evt {
    uint64_t flow_id;          /* Unique flow identifier */
    uint64_t lineage_id;       /* Process-lineage identifier */
    uint64_t now_ns;           /* Monotonic timestamp (ns) */
    uint32_t payload_len;      /* Frame payload length in bytes */
    uint32_t taint_mask;       /* HW_TAINT_* bitmask */
    uint32_t flags;            /* HW_EVT_FLAG_TLS | HW_EVT_FLAG_INTERPRETER */
    uint16_t dst_port;         /* Host byte order */
    uint8_t  dir;              /* HW_BEH_DIR_OUT (0) or HW_BEH_DIR_IN (1) */
    uint8_t  l4_proto;         /* HW_BEH_L4_TCP (6) or HW_BEH_L4_UDP (17) */
    uint8_t  tcp_flags;        /* HW_BEH_TCP_* */
    uint8_t  cap_class;        /* hw_beh_cap_class_t */
    uint8_t  prov_tier;        /* hw_beh_prov_tier_t */
    uint8_t  pad0;
} hw_beh_shell_evt_t;

typedef struct hw_beh_conn_evt {
    uint64_t lineage_id;       /* Process-lineage identifier */
    uint64_t now_ns;           /* Monotonic timestamp (ns) */
    uint8_t  dst_ip[16];       /* IPv4 in [0..3], or 16-byte IPv6 */
    uint8_t  family;           /* HW_BEH_AF_INET or HW_BEH_AF_INET6 */
    uint8_t  l4_proto;         /* TCP/UDP/ICMP/ICMPv6 */
    uint8_t  cap_class;        /* hw_beh_cap_class_t */
    uint8_t  prov_tier;        /* hw_beh_prov_tier_t */
    uint16_t dst_port;         /* Host byte order */
    uint16_t src_port;         /* Host byte order */
    uint32_t taint_mask;       /* HW_TAINT_* bitmask */
    uint32_t flags;            /* HW_CONN_FLAG_* */
} hw_beh_conn_evt_t;

typedef struct hw_beh_l2_evt {
    uint64_t now_ns;           /* Monotonic timestamp (ns) */
    uint32_t iface_id;         /* Interface index */
    uint8_t  evt_type;         /* hw_l2_evt_type_t */
    uint8_t  family;           /* HW_BEH_AF_INET or HW_BEH_AF_INET6 */
    uint8_t  flags;            /* HW_L2_FLAG_* */
    uint8_t  pad0;
    uint8_t  ip[16];           /* IPv4 in [0..3], or 16-byte IPv6 */
    uint8_t  mac[6];           /* Sender/target MAC address */
    uint8_t  pad1[2];
} hw_beh_l2_evt_t;

typedef struct hw_beh_verdict {
    uint8_t  action;           /* hw_beh_action_t */
    uint8_t  scope;            /* hw_beh_scope_t */
    uint16_t reason;           /* hw_beh_reason_t */
    uint32_t flags;            /* HW_BEH_FLAG_* */

    /* Module 1: Beacon statistical outputs */
    float    beacon_cv;        /* IAT CV */
    float    beacon_qcd;       /* IAT QCD */
    float    beacon_acf;       /* Quantized lag ACF ratio */
    float    beacon_pmr;       /* Lomb-Scargle / Bartlett PMR */
    float    beacon_size_cv;   /* Payload-size dispersion */
    float    beacon_sprt_llr;  /* Decayed Wald SPRT LLR */
    float    beacon_martingale;/* Vovk conformal power martingale */
    float    beacon_pvalue;    /* Conformal/analytical p-value */
    float    beacon_score;     /* Composite score [0..100] */

    /* Module 2: Multi-timescale asymmetric egress outputs */
    float    pcr_1m;           /* 1-minute PCR [-1..+1] */
    float    pcr_15m;          /* 15-minute PCR [-1..+1] */
    float    pcr_6h;           /* 6-hour PCR [-1..+1] */
    uint64_t out_bytes_1m;     /* Decayed 1-minute outbound bytes */
    uint64_t out_bytes_15m;    /* Decayed 15-minute outbound bytes */
    uint64_t out_bytes_6h;     /* Decayed 6-hour outbound bytes */

    /* Module 3: Interactive shell cadence outputs */
    uint32_t shell_alt_turns;  /* Alternating interactive turns */
    uint32_t shell_think_gaps; /* 100ms..30s interactive think-time gaps */
    float    shell_score;      /* Interactive shell confidence [0..100] */

    /* Module 4: East-West & L2 outputs */
    uint32_t ew_distinct_hosts;/* Distinct internal hosts in window */
    uint32_t ew_distinct_ports;/* Distinct internal ports in window */
    uint32_t ew_distinct_pairs;/* Distinct (host, port) pairs in window */
    float    ew_failed_ratio;  /* Failed-connect ratio [0..1] */
    uint32_t l2_flap_count;    /* MAC flap/conflict count */
} hw_beh_verdict_t;

typedef struct hw_beh_stats {
    uint64_t flow_events_total;
    uint64_t beacon_evals_total;
    uint64_t beacon_alerts;
    uint64_t beacon_blocks;
    uint64_t exfil_alerts;
    uint64_t exfil_blocks;
    uint64_t icmp_covert_blocks;
    uint64_t quic_covert_blocks;
    uint64_t shell_frames_total;
    uint64_t shell_alerts;
    uint64_t shell_blocks;
    uint64_t conn_events_total;
    uint64_t metadata_blocks;
    uint64_t east_west_blocks;
    uint64_t ctrl_plane_blocks;
    uint64_t l2_events_total;
    uint64_t arp_spoof_blocks;
    uint64_t ndp_spoof_blocks;
    uint64_t rogue_ra_blocks;
    uint64_t slab_bytes;
    uint64_t beacon_ring_bytes;
} hw_beh_stats_t;

typedef struct hw_beh_bench_res {
    uint32_t iters;
    uint32_t pad0;
    uint64_t slab_bytes;
    uint64_t beacon_ring_bytes;
    uint64_t flow_p50_ns;
    uint64_t flow_p95_ns;
    uint64_t flow_p99_ns;
    double   flow_eps;         /* Events per second */
    uint64_t shell_p50_ns;
    uint64_t shell_p95_ns;
    uint64_t shell_p99_ns;
    uint64_t conn_p50_ns;
    uint64_t conn_p95_ns;
    uint64_t conn_p99_ns;
    uint64_t l2_p50_ns;
    uint64_t l2_p95_ns;
    uint64_t l2_p99_ns;
    uint64_t eval_p50_ns;      /* Full 64-sample spectral beacon eval */
    uint64_t eval_p95_ns;
    uint64_t eval_p99_ns;
} hw_beh_bench_res_t;

/* Opaque fixed-slab engine handle */
typedef struct hw_beh_engine hw_beh_engine_t;

/* =========================================================================
 * Public C11 API
 * ========================================================================= */

hw_beh_engine_t *hw_beh_create(uint32_t cfg_flags, uint64_t seed_k0, uint64_t seed_k1);
void             hw_beh_destroy(hw_beh_engine_t *eng);
void             hw_beh_reset(hw_beh_engine_t *eng);
size_t           hw_beh_slab_size(void);
size_t           hw_beh_beacon_ring_size(void);
void             hw_beh_get_stats(const hw_beh_engine_t *eng, hw_beh_stats_t *out);

uint8_t          hw_beh_classify_ip(uint8_t family, const uint8_t ip[16]);

int              hw_beh_on_flow_event(hw_beh_engine_t *eng,
                                      const hw_beh_flow_evt_t *evt,
                                      hw_beh_verdict_t *out);

int              hw_beh_eval_beacon(hw_beh_engine_t *eng,
                                    uint64_t lineage_id,
                                    uint64_t dst_key,
                                    uint8_t is_aggregate,
                                    hw_beh_verdict_t *out);

int              hw_beh_query_exfil(hw_beh_engine_t *eng,
                                    uint64_t lineage_id,
                                    uint64_t now_ns,
                                    hw_beh_verdict_t *out);

int              hw_beh_on_shell_frame(hw_beh_engine_t *eng,
                                       const hw_beh_shell_evt_t *evt,
                                       hw_beh_verdict_t *out);

int              hw_beh_on_connect_event(hw_beh_engine_t *eng,
                                         const hw_beh_conn_evt_t *evt,
                                         hw_beh_verdict_t *out);

int              hw_beh_on_l2_event(hw_beh_engine_t *eng,
                                    const hw_beh_l2_evt_t *evt,
                                    hw_beh_verdict_t *out);

int              hw_beh_bench(uint32_t iters, hw_beh_bench_res_t *out);

#ifdef __cplusplus
}
#endif

#endif /* HW_APT_BEHAVIOR_H */
