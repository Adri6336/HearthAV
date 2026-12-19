/*
 * HearthWall Pillar C — Zero-Decryption Protocol Coherence & Cryptographic DPI Engine
 * (HearthAV Research Branch 3, Cycle 4: Hypotheses H5 & H6)
 *
 * Design guarantees:
 *   - Self-contained C11: ZERO external library dependencies (no OpenSSL, no libm).
 *   - Fixed-slab arena <= 12 MiB total; ZERO malloc/free on all hot paths.
 *   - RFC-verified SHA-256, HMAC-SHA256, HKDF-Extract, HKDF-Expand-Label,
 *     AES-128-ECB, and AES-128-GCM (4-bit Shoup GHASH + CTR, constant-time tag check).
 *   - Stateful TLS ClientHello/ServerHello tap supporting 1-byte/5-byte record splits
 *     up to 4,096 wire bytes, exact FoxIO JA4/JA4Q/JA4S with GREASE filtering,
 *     and Binary-vs-TLS-Stack coherence checking.
 *   - Real RFC 9000 / RFC 9001 / RFC 9369 QUIC v1 & v2 Initial packet unprotection
 *     (zero MITM, zero private keys), coalesced packet handling, and multi-packet
 *     CRYPTO frame reassembly.
 *   - Wire-level RFC 1035 DNS parser with strict anti-loop compression pointer bounds,
 *     CNAME-aware RRset/TTL binding cache (A/AAAA/CNAME/HTTPS/SVCB), 5-feature DNS
 *     tunneling & DGA detector, and DoT/DoQ/DoH bypass gate.
 *   - SSH banner + RFC 4253 SSH_MSG_KEXINIT HASSH fingerprinting & protocol-port coherence.
 */

#ifndef HW_PROTO_DPI_H
#define HW_PROTO_DPI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Constants & Limits
 * ========================================================================= */

#define HW_PROTO_SLAB_MAX_BYTES   (12U * 1024U * 1024U) /* Hard <= 12 MiB cap */
#define HW_PROTO_TLS_WIRE_LIMIT   4096U
#define HW_PROTO_DNS_MAX_JUMPS    16U
#define HW_PROTO_DNS_MAX_NAME     253U

#define HW_QUIC_VERSION_1         0x00000001U
#define HW_QUIC_VERSION_2         0x6b3343cfU

#define HW_AF_INET                2U
#define HW_AF_INET6               10U

#define HW_L4_TCP                 6U
#define HW_L4_UDP                 17U

#define HW_PROTO_DIR_C2S          0U /* Client -> Server (outbound/request) */
#define HW_PROTO_DIR_S2C          1U /* Server -> Client (inbound/response) */

/* =========================================================================
 * Binary / Process Stack Profiles (H5 / H6)
 * ========================================================================= */

typedef enum hw_bin_profile {
    HW_BIN_GENERIC   = 0,  /* General/unknown application */
    HW_BIN_FIREFOX   = 1,  /* Mozilla NSS browser (TLS 1.3, h2/h3, ECH allowed) */
    HW_BIN_CHROME    = 2,  /* BoringSSL browser (TLS 1.3, GREASE, h2/h3, ECH allowed) */
    HW_BIN_CURL      = 3,  /* libcurl / OpenSSL / GnuTLS CLI */
    HW_BIN_APT       = 4,  /* Distro package updater (apt/dnf/pacman) */
    HW_BIN_PYTHON    = 5,  /* Python ssl / urllib / requests */
    HW_BIN_SSH       = 6,  /* OpenSSH client/server */
    HW_BIN_RESOLVER  = 7,  /* systemd-resolved / unbound (authorized DoT/DoQ/DoH) */
    HW_BIN_VPN       = 8,  /* WireGuard / Tailscale / OpenVPN (direct-IP exempt) */
    HW_BIN_GAME_P2P  = 9,  /* Steam / Valve SDR / WebRTC / P2P (direct-IP exempt) */
    HW_BIN_CONTAINER = 10, /* Docker / Podman daemon (direct-IP exempt) */
    HW_BIN_UNTRUSTED = 11, /* Downloads / /tmp / memfd / unpackaged (strictest) */
    HW_BIN_COUNT     = 12,
} hw_bin_profile_t;

/* =========================================================================
 * Engine Configuration Flags
 * ========================================================================= */

#define HW_PROTO_CFG_ALLOW_BROWSER_DOH   (1U << 0) /* Permit FIREFOX/CHROME DoH (default ON) */
#define HW_PROTO_CFG_ENFORCE_DNS_BINDING (1U << 1) /* Enforce bare-IP / SNI-DNS binding (default ON) */
#define HW_PROTO_CFG_ENFORCE_STACK_COH   (1U << 2) /* Enforce Binary-vs-TLS/SSH stack coherence (default ON) */
#define HW_PROTO_CFG_ENFORCE_DOH_DOT_DOQ (1U << 3) /* Enforce DoH/DoT/DoQ bypass gate (default ON) */
#define HW_PROTO_CFG_STRICT_NONBROWSER_ECH (1U << 4) /* Flag ECH from non-browser profiles (default OFF except UNTRUSTED/APT) */

#define HW_PROTO_CFG_DEFAULT (HW_PROTO_CFG_ALLOW_BROWSER_DOH | \
                              HW_PROTO_CFG_ENFORCE_DNS_BINDING | \
                              HW_PROTO_CFG_ENFORCE_STACK_COH | \
                              HW_PROTO_CFG_ENFORCE_DOH_DOT_DOQ)

/* =========================================================================
 * Verdicts, Protocols, Flags & Reason Codes
 * ========================================================================= */

typedef enum hw_proto_action {
    HW_PROTO_ACT_PASS      = 0,
    HW_PROTO_ACT_ALERT     = 1,
    HW_PROTO_ACT_BLOCK     = 2,
    HW_PROTO_ACT_NEED_MORE = 3,
} hw_proto_action_t;

typedef enum hw_proto_kind {
    HW_PROTO_KIND_NONE    = 0,
    HW_PROTO_KIND_TLS     = 1,
    HW_PROTO_KIND_QUIC_V1 = 2,
    HW_PROTO_KIND_QUIC_V2 = 3,
    HW_PROTO_KIND_DNS     = 4,
    HW_PROTO_KIND_SSH     = 5,
    HW_PROTO_KIND_HTTP    = 6,
    HW_PROTO_KIND_RAW     = 7,
} hw_proto_kind_t;

typedef enum hw_proto_reason {
    HW_PROTO_REASON_OK                   = 0,
    HW_PROTO_REASON_NEED_MORE            = 1,

    /* TLS & QUIC Coherence (H5) */
    HW_PROTO_REASON_TLS_MALFORMED        = 100,
    HW_PROTO_REASON_TLS_STACK_DISSONANCE = 101,
    HW_PROTO_REASON_UNAUTH_ECH           = 102,
    HW_PROTO_REASON_QUIC_MALFORMED       = 110,
    HW_PROTO_REASON_QUIC_AUTH_FAIL       = 111,
    HW_PROTO_REASON_DOQ_BYPASS           = 112,

    /* DNS Coherence, Tunneling & Resolver Bypass (H6) */
    HW_PROTO_REASON_DNS_MALFORMED        = 200,
    HW_PROTO_REASON_DNS_BYPASS_BARE_IP   = 201,
    HW_PROTO_REASON_SNI_DNS_MISMATCH     = 202,
    HW_PROTO_REASON_DNS_TUNNEL           = 203,
    HW_PROTO_REASON_DNS_DGA_NXDOMAIN     = 204,
    HW_PROTO_REASON_DOT_DOQ_BYPASS       = 205,
    HW_PROTO_REASON_DOH_BYPASS           = 206,

    /* SSH & Protocol-Port Coherence (H5) */
    HW_PROTO_REASON_PROTO_PORT_MISMATCH  = 300,
    HW_PROTO_REASON_SSH_STACK_DISSONANCE = 301,
    HW_PROTO_REASON_SSH_MALFORMED        = 302,
} hw_proto_reason_t;

/* Verdict diagnostic flags */
#define HW_PROTO_FLAG_GREASE_PRESENT    (1U << 0)
#define HW_PROTO_FLAG_ECH_PRESENT       (1U << 1)
#define HW_PROTO_FLAG_DNS_MATCHED       (1U << 2)
#define HW_PROTO_FLAG_DNS_CNAME_MATCH   (1U << 3)
#define HW_PROTO_FLAG_DNS_EXEMPT_IP     (1U << 4)
#define HW_PROTO_FLAG_DNS_EXEMPT_BIN    (1U << 5)
#define HW_PROTO_FLAG_DNS_BENIGN_EXEMPT (1U << 6)
#define HW_PROTO_FLAG_QUIC_COALESCED    (1U << 7)
#define HW_PROTO_FLAG_QUIC_PADDING_HIGH (1U << 8)
#define HW_PROTO_FLAG_CLEARTEXT_SHELL   (1U << 9)
#define HW_PROTO_FLAG_SERVER_HELLO      (1U << 10)
#define HW_PROTO_FLAG_JA4_PIN_MISMATCH  (1U << 11)
#define HW_PROTO_FLAG_DOH_ENDPOINT      (1U << 12)
#define HW_PROTO_FLAG_DOQ_ALPN          (1U << 13)
#define HW_PROTO_FLAG_SSH_KEX_PARSED    (1U << 14)

/* =========================================================================
 * Input Flow Context & Output Verdict Structures
 * ========================================================================= */

typedef struct hw_proto_flow_ctx {
    uint64_t flow_id;       /* Unique flow identifier (for multi-chunk reassembly) */
    uint64_t proc_id;       /* Process/lineage identifier (for per-proc DNS windows) */
    uint64_t now_ns;        /* Monotonic timestamp in nanoseconds */
    uint8_t  dst_ip[16];    /* IPv4 in bytes [0..3], or 16-byte IPv6 */
    uint8_t  family;        /* HW_AF_INET (2) or HW_AF_INET6 (10) */
    uint8_t  l4_proto;      /* HW_L4_TCP (6) or HW_L4_UDP (17) */
    uint8_t  dir;           /* HW_PROTO_DIR_C2S (0) or HW_PROTO_DIR_S2C (1) */
    uint8_t  bin_profile;   /* hw_bin_profile_t */
    uint16_t src_port;      /* Host byte order */
    uint16_t dst_port;      /* Host byte order */
} hw_proto_flow_ctx_t;

typedef struct hw_proto_verdict {
    uint8_t  action;            /* hw_proto_action_t */
    uint8_t  proto_detected;    /* hw_proto_kind_t */
    uint16_t reason;            /* hw_proto_reason_t */
    uint32_t flags;             /* HW_PROTO_FLAG_* bitmask */
    uint16_t tls_version;       /* Negotiated/supported max TLS version (e.g. 0x0304) */
    uint16_t cipher_count;      /* Non-GREASE cipher suite count */
    uint16_t ext_count;         /* Non-GREASE extension count */
    uint16_t dns_qtype;         /* DNS Question QTYPE */
    uint8_t  dns_rcode;         /* DNS Response RCODE */
    uint8_t  dns_answer_count;  /* Number of parsed answer/additional RRs */
    uint8_t  quic_pn_len;       /* Decoded QUIC packet number byte length (1..4) */
    uint8_t  pad0;
    uint32_t quic_version;      /* QUIC version (v1=0x00000001, v2=0x6b3343cf) */
    uint32_t quic_pn;           /* Decoded QUIC packet number */
    float    dns_entropy;       /* Subdomain Shannon entropy (bits/char) */
    float    dns_tunnel_score;  /* 5-feature composite tunneling score [0..100] */
    uint32_t dns_unique_subs;   /* Estimated unique subdomains for apex in 60s window */
    uint32_t dns_nxdomain_count;/* NXDOMAIN count for apex in 60s window */
    char     ja4[48];           /* JA4 / JA4Q / JA4S string */
    char     sni[256];          /* Extracted TLS/QUIC SNI or DNS QNAME */
    char     alpn[32];          /* First non-GREASE ALPN protocol (e.g., "h2", "h3", "doq") */
    char     hassh[40];         /* SSH HASSH (32-char lowercase SHA-256 hex prefix) */
    char     ssh_banner[96];    /* SSH-2.0-... version banner */
} hw_proto_verdict_t;

/* Direct QUIC Initial unprotection output (for RFC vector verification & callers) */
typedef struct hw_quic_initial_out {
    uint32_t version;
    uint32_t pn;
    uint8_t  pn_len;
    uint8_t  dcid_len;
    uint8_t  scid_len;
    uint8_t  unprotected_first;
    uint8_t  dcid[20];
    uint8_t  scid[20];
    uint32_t pkt_consumed;      /* Total bytes of this Initial packet (supports coalescing) */
    uint32_t plaintext_len;     /* Decrypted QUIC frame payload length */
    uint32_t padding_bytes;     /* Count of 0x00 PADDING frame bytes */
    uint32_t crypto_offset;     /* First CRYPTO frame offset */
    uint32_t crypto_len;        /* First CRYPTO frame length */
    uint8_t  plaintext[2048];   /* Decrypted payload */
} hw_quic_initial_out_t;

/* Engine statistics */
typedef struct hw_proto_stats {
    uint64_t tcp_chunks_total;
    uint64_t tls_client_hellos;
    uint64_t tls_server_hellos;
    uint64_t tls_stack_dissonance;
    uint64_t quic_initials_ok;
    uint64_t quic_initials_auth_fail;
    uint64_t quic_v1_ok;
    uint64_t quic_v2_ok;
    uint64_t dns_msgs_total;
    uint64_t dns_malformed;
    uint64_t dns_rrset_bindings;
    uint64_t dns_tunnels_flagged;
    uint64_t dns_bare_ip_flagged;
    uint64_t sni_dns_mismatches;
    uint64_t doh_dot_doq_blocked;
    uint64_t ssh_kex_parsed;
    uint64_t ssh_dissonance;
    uint64_t proto_port_mismatches;
    uint64_t slab_bytes;
} hw_proto_stats_t;

/* Native C11 benchmark output */
typedef struct hw_proto_bench_res {
    uint32_t iters;
    uint32_t pad0;
    uint64_t slab_bytes;
    uint64_t tls_p50_ns;
    uint64_t tls_p95_ns;
    uint64_t tls_p99_ns;
    uint64_t dns_p50_ns;
    uint64_t dns_p95_ns;
    uint64_t dns_p99_ns;
    uint64_t quic_v1_p50_ns;
    uint64_t quic_v1_p95_ns;
    uint64_t quic_v1_p99_ns;
    uint64_t quic_v2_p50_ns;
    uint64_t quic_v2_p95_ns;
    uint64_t quic_v2_p99_ns;
} hw_proto_bench_res_t;

/* Opaque fixed-slab engine handle */
typedef struct hw_proto_engine hw_proto_engine_t;

/* =========================================================================
 * Self-Contained RFC-Verified Crypto Primitives
 * ========================================================================= */

void hw_sha256(const uint8_t *data, size_t len, uint8_t out32[32]);

void hw_hmac_sha256(const uint8_t *key, size_t key_len,
                    const uint8_t *data, size_t data_len,
                    uint8_t out32[32]);

void hw_hkdf_extract(const uint8_t *salt, size_t salt_len,
                     const uint8_t *ikm, size_t ikm_len,
                     uint8_t prk32[32]);

int  hw_hkdf_expand(const uint8_t prk32[32],
                    const uint8_t *info, size_t info_len,
                    uint8_t *okm, size_t okm_len);

int  hw_hkdf_expand_label(const uint8_t secret32[32],
                          const char *label, size_t label_len,
                          const uint8_t *context, size_t context_len,
                          uint8_t *out, size_t out_len);

void hw_aes128_ecb_encrypt(const uint8_t key16[16],
                           const uint8_t in16[16],
                           uint8_t out16[16]);

int  hw_aes128_gcm_encrypt(const uint8_t key16[16],
                           const uint8_t nonce12[12],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *pt, size_t pt_len,
                           uint8_t *ct_out,
                           uint8_t tag16[16]);

int  hw_aes128_gcm_decrypt(const uint8_t key16[16],
                           const uint8_t nonce12[12],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *ct, size_t ct_len,
                           const uint8_t tag16[16],
                           uint8_t *pt_out);

int  hw_quic_derive_initial_keys(uint32_t quic_version,
                                 const uint8_t *dcid, size_t dcid_len,
                                 uint8_t is_server,
                                 uint8_t key16[16],
                                 uint8_t iv12[12],
                                 uint8_t hp16[16]);

int  hw_quic_unprotect_initial(const uint8_t *pkt, size_t pkt_len,
                               uint8_t is_server,
                               hw_quic_initial_out_t *out);

/* =========================================================================
 * Engine Lifecycle & Policy Configuration
 * ========================================================================= */

hw_proto_engine_t *hw_proto_create(uint64_t seed_lo, uint64_t seed_hi);
void               hw_proto_destroy(hw_proto_engine_t *eng);
void               hw_proto_reset(hw_proto_engine_t *eng);
void               hw_proto_set_config(hw_proto_engine_t *eng, uint32_t cfg_flags);
int                hw_proto_add_resolver(hw_proto_engine_t *eng, const uint8_t ip[16], uint8_t family);
int                hw_proto_add_ssh_port(hw_proto_engine_t *eng, uint16_t port);
int                hw_proto_add_ja4_pin(hw_proto_engine_t *eng, uint8_t bin_profile, const char *ja4);
int                hw_proto_add_doh_domain(hw_proto_engine_t *eng, const char *domain);

/* =========================================================================
 * Hot-Path Zero-Malloc Protocol Coherence Inspection
 * ========================================================================= */

hw_proto_verdict_t hw_proto_inspect_tcp(hw_proto_engine_t *eng,
                                        const hw_proto_flow_ctx_t *ctx,
                                        const uint8_t *payload,
                                        uint32_t len);

hw_proto_verdict_t hw_proto_inspect_quic(hw_proto_engine_t *eng,
                                         const hw_proto_flow_ctx_t *ctx,
                                         const uint8_t *udp_payload,
                                         uint32_t len);

hw_proto_verdict_t hw_proto_inspect_dns(hw_proto_engine_t *eng,
                                        const hw_proto_flow_ctx_t *ctx,
                                        const uint8_t *dns_msg,
                                        uint32_t len);

hw_proto_verdict_t hw_proto_check_bare_ip(hw_proto_engine_t *eng,
                                          const hw_proto_flow_ctx_t *ctx);

/* Query RRset cache directly: 1=matched, 0=no active binding, -1=bound but SNI mismatch */
int hw_proto_dns_lookup(const hw_proto_engine_t *eng,
                        const uint8_t ip[16],
                        uint8_t family,
                        const char *sni_or_null,
                        uint64_t now_ns);

/* =========================================================================
 * Introspection, Native Benchmark & String Helpers
 * ========================================================================= */

void        hw_proto_stats(const hw_proto_engine_t *eng, hw_proto_stats_t *out);
size_t      hw_proto_slab_bytes(void);
int         hw_proto_bench(hw_proto_bench_res_t *out, uint32_t iters);
const char *hw_proto_action_name(uint8_t action);
const char *hw_proto_reason_name(uint16_t reason);
const char *hw_proto_bin_name(uint8_t bin_profile);

#ifdef __cplusplus
}
#endif

#endif /* HW_PROTO_DPI_H */
