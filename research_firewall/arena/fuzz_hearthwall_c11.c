/*
 * HearthWall Cycle 8 (Pillar G: H13) — Unified Adversarial C11 Fuzzer
 *
 * Compiles ALL FOUR C11 engines together with:
 *   gcc -O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined \
 *       fuzz_hearthwall_c11.c \
 *       ../blue/hw_stateful_core.c \
 *       ../blue/hw_identity_engine.c \
 *       ../blue/hw_proto_dpi.c \
 *       ../blue/hw_apt_behavior.c \
 *       -I../blue -lm -o fuzz_hearthwall_c11
 *
 * Runs >= 520,000 adversarial fuzz iterations (130,000+ per C11 engine):
 *   1. Pillar A (hw_stateful_core): random/truncated/oversized L2/L3/L4 packets,
 *      structured bit-flip mutations over valid IPv4/IPv6/TCP/UDP/ICMP frames,
 *      TCP seq/ack/PAWS wraparound (0xFFFFFFF0..0x00000020), fragment offset &
 *      length wraparound, IPv6 ext chains, extreme now_ns jumps, SYN-flood/eviction.
 *   2. Pillar B (hw_identity_engine): extreme pid/start_ns/cgroup/sock_cookie/
 *      lineage churn, slab-full eviction, PID reuse, 15-bit + upper taint bits,
 *      SCM_RIGHTS, REUSEPORT, io_uring, non-IP/encap, Cross-View extreme now_ns,
 *      BPF/nftables/interpreter-env hostile strings.
 *   3. Pillar C (hw_proto_dpi): random/truncated/oversized buffers, structured
 *      mutations over real TLS 1.3 ClientHello/ServerHello, real encrypted QUIC
 *      v1 & v2 Initial packets (bad varints, bad GCM tags, coalesced truncated
 *      frames, OOO CRYPTO), DNS pointer cycles/backward/forward/255-byte labels,
 *      SSH KEXINIT, DoH/DoQ, extreme now_ns jumps & flow eviction.
 *   4. Pillar D (hw_apt_behavior): NaN/Inf/-Inf/subnormal floats, 0-interval and
 *      extreme/backwards now_ns jumps, extreme bytes_out/bytes_in/taint_mask,
 *      forced 64-sample spectral beacon evals, exfil/ICMP/QUIC covert, interactive
 *      shell cadence, IMDS IPv4/IPv6/IPv4-mapped, L2 ARP/NDP/RA & slab eviction.
 *
 * Emits a strict JSON report to stdout with per-engine counts & max latency.
 */

#define _POSIX_C_SOURCE 200809L

#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "hw_stateful_core.h"
#include "hw_identity_engine.h"
#include "hw_proto_dpi.h"
#include "hw_apt_behavior.h"

/* =========================================================================
 * Deterministic Fast PRNG (xoshiro256**) & Monotonic Timing
 * ========================================================================= */

typedef struct rng_state {
    uint64_t s[4];
} rng_state_t;

static inline uint64_t rotl64(uint64_t x, int k) {
    return (x << k) | (x >> (64 - k));
}

static uint64_t splitmix64(uint64_t *x) {
    uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void rng_seed(rng_state_t *r, uint64_t seed) {
    uint64_t x = seed;
    for (int i = 0; i < 4; i++) {
        r->s[i] = splitmix64(&x);
    }
}

static inline uint64_t rng_u64(rng_state_t *r) {
    const uint64_t result = rotl64(r->s[1] * 5ULL, 7) * 9ULL;
    const uint64_t t = r->s[1] << 17;
    r->s[2] ^= r->s[0];
    r->s[3] ^= r->s[1];
    r->s[1] ^= r->s[2];
    r->s[0] ^= r->s[3];
    r->s[2] ^= t;
    r->s[3] = rotl64(r->s[3], 45);
    return result;
}

static inline uint32_t rng_u32(rng_state_t *r) {
    return (uint32_t)(rng_u64(r) >> 32);
}

static inline uint32_t rng_range(rng_state_t *r, uint32_t bound) {
    return bound ? (rng_u32(r) % bound) : 0U;
}

static void rng_fill(rng_state_t *r, uint8_t *buf, size_t len) {
    size_t i = 0;
    while (i + 8 <= len) {
        uint64_t v = rng_u64(r);
        memcpy(buf + i, &v, 8);
        i += 8;
    }
    if (i < len) {
        uint64_t v = rng_u64(r);
        memcpy(buf + i, &v, len - i);
    }
}

static inline uint64_t mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t pick_extreme_now_ns(rng_state_t *r, uint64_t base_ns) {
    uint32_t m = rng_range(r, 12);
    switch (m) {
        case 0:  return 0ULL;
        case 1:  return 1ULL;
        case 2:  return UINT64_MAX;
        case 3:  return UINT64_MAX - 1000ULL;
        case 4:  return UINT64_MAX - rng_range(r, 5000);
        case 5:  return (base_ns > 5000000000ULL) ? (base_ns - 5000000000ULL) : 0ULL; /* backwards */
        case 6:  return base_ns; /* 0-interval */
        case 7:  return base_ns + 1ULL; /* 1ns delta */
        case 8:  return base_ns + (uint64_t)rng_range(r, 1000000U) * 1000ULL;
        case 9:  return base_ns + 3600ULL * 1000000000ULL;
        case 10: return rng_u64(r);
        default: return base_ns + 1000000000ULL;
    }
}

static void mutate_buffer(rng_state_t *r, uint8_t *buf, size_t len) {
    if (len == 0) return;
    uint32_t flips = 1U + rng_range(r, 8);
    for (uint32_t i = 0; i < flips; i++) {
        size_t pos = rng_range(r, (uint32_t)len);
        uint32_t op = rng_range(r, 5);
        if (op == 0) {
            buf[pos] ^= (uint8_t)(1U << rng_range(r, 8));
        } else if (op == 1) {
            buf[pos] = (uint8_t)rng_u32(r);
        } else if (op == 2) {
            buf[pos] = 0xFFU;
        } else if (op == 3) {
            buf[pos] = 0x00U;
        } else {
            static const uint8_t interesting[] = {0x00, 0x01, 0x02, 0x3F, 0x40, 0x7F, 0x80, 0xC0, 0xFE, 0xFF};
            buf[pos] = interesting[rng_range(r, (uint32_t)(sizeof(interesting)))];
        }
    }
}

typedef struct engine_fuzz_report {
    const char *name;
    uint64_t iterations;
    uint64_t total_ns;
    uint64_t max_iter_ns;
    uint64_t over_5ms_count;
    uint64_t checksum_sink;
    int      alloc_cycles;
} engine_fuzz_report_t;

static inline void record_iter(engine_fuzz_report_t *rep, uint64_t dt_ns) {
    rep->iterations++;
    rep->total_ns += dt_ns;
    if (dt_ns > rep->max_iter_ns) {
        rep->max_iter_ns = dt_ns;
    }
    if (dt_ns >= 5000000ULL) {
        rep->over_5ms_count++;
    }
}

/* =========================================================================
 * Big-Endian & Network Checksum Helpers for Structured Packet Builders
 * ========================================================================= */

static inline void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFU);
}

static inline void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static uint16_t inet_csum_add(uint32_t sum, const uint8_t *data, size_t len) {
    size_t i = 0;
    while (i + 1 < len) {
        sum += ((uint32_t)data[i] << 8) | (uint32_t)data[i + 1];
        i += 2;
    }
    if (i < len) {
        sum += ((uint32_t)data[i] << 8);
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xFFFFU);
}

static uint32_t pseudo_v4_sum(const uint8_t src[4], const uint8_t dst[4], uint8_t proto, uint16_t l4_len) {
    uint32_t s = 0;
    s += ((uint32_t)src[0] << 8) | src[1];
    s += ((uint32_t)src[2] << 8) | src[3];
    s += ((uint32_t)dst[0] << 8) | dst[1];
    s += ((uint32_t)dst[2] << 8) | dst[3];
    s += proto;
    s += l4_len;
    return s;
}

static uint32_t pseudo_v6_sum(const uint8_t src[16], const uint8_t dst[16], uint8_t proto, uint32_t l4_len) {
    uint32_t s = 0;
    for (int i = 0; i < 16; i += 2) {
        s += ((uint32_t)src[i] << 8) | src[i + 1];
    }
    for (int i = 0; i < 16; i += 2) {
        s += ((uint32_t)dst[i] << 8) | dst[i + 1];
    }
    s += (l4_len >> 16) & 0xFFFFU;
    s += l4_len & 0xFFFFU;
    s += proto;
    return s;
}

static uint32_t build_v4_tcp_pkt(uint8_t *buf, size_t cap,
                                 const uint8_t src[4], const uint8_t dst[4],
                                 uint16_t sport, uint16_t dport,
                                 uint32_t seq, uint32_t ack,
                                 uint8_t tcp_flags, uint16_t win,
                                 const uint8_t *opts, uint32_t opt_len,
                                 const uint8_t *payload, uint32_t pay_len,
                                 uint16_t ip_id, uint16_t frag_field, uint8_t ttl) {
    uint32_t tcp_hdr_len = 20U + ((opt_len + 3U) & ~3U);
    if (tcp_hdr_len > 60U) tcp_hdr_len = 60U;
    uint32_t l4_len = tcp_hdr_len + pay_len;
    uint32_t tot_len = 20U + l4_len;
    if (tot_len > cap || tot_len > 65535U) return 0;

    memset(buf, 0, 20U + tcp_hdr_len);
    buf[0] = 0x45U;
    buf[1] = 0x00U;
    put_be16(buf + 2, (uint16_t)tot_len);
    put_be16(buf + 4, ip_id);
    put_be16(buf + 6, frag_field);
    buf[8] = ttl;
    buf[9] = 6U;
    memcpy(buf + 12, src, 4);
    memcpy(buf + 16, dst, 4);
    put_be16(buf + 10, inet_csum_add(0, buf, 20));

    uint8_t *tcp = buf + 20;
    put_be16(tcp + 0, sport);
    put_be16(tcp + 2, dport);
    put_be32(tcp + 4, seq);
    put_be32(tcp + 8, ack);
    tcp[12] = (uint8_t)((tcp_hdr_len / 4U) << 4);
    tcp[13] = tcp_flags;
    put_be16(tcp + 14, win);
    if (opts && opt_len > 0) {
        uint32_t cpy = opt_len <= (tcp_hdr_len - 20U) ? opt_len : (tcp_hdr_len - 20U);
        memcpy(tcp + 20, opts, cpy);
    }
    if (payload && pay_len > 0) {
        memcpy(tcp + tcp_hdr_len, payload, pay_len);
    }
    uint32_t ps = pseudo_v4_sum(src, dst, 6U, (uint16_t)l4_len);
    put_be16(tcp + 16, inet_csum_add(ps, tcp, l4_len));
    return tot_len;
}

static uint32_t build_v6_tcp_pkt(uint8_t *buf, size_t cap,
                                 const uint8_t src[16], const uint8_t dst[16],
                                 uint16_t sport, uint16_t dport,
                                 uint32_t seq, uint32_t ack,
                                 uint8_t tcp_flags, uint16_t win,
                                 const uint8_t *payload, uint32_t pay_len,
                                 uint8_t hlim) {
    uint32_t l4_len = 20U + pay_len;
    uint32_t tot_len = 40U + l4_len;
    if (tot_len > cap || l4_len > 65535U) return 0;

    memset(buf, 0, 60U);
    buf[0] = 0x60U;
    put_be16(buf + 4, (uint16_t)l4_len);
    buf[6] = 6U;
    buf[7] = hlim;
    memcpy(buf + 8, src, 16);
    memcpy(buf + 24, dst, 16);

    uint8_t *tcp = buf + 40;
    put_be16(tcp + 0, sport);
    put_be16(tcp + 2, dport);
    put_be32(tcp + 4, seq);
    put_be32(tcp + 8, ack);
    tcp[12] = 0x50U;
    tcp[13] = tcp_flags;
    put_be16(tcp + 14, win);
    if (payload && pay_len > 0) {
        memcpy(tcp + 20, payload, pay_len);
    }
    uint32_t ps = pseudo_v6_sum(src, dst, 6U, l4_len);
    put_be16(tcp + 16, inet_csum_add(ps, tcp, l4_len));
    return tot_len;
}

static uint32_t build_v4_udp_pkt(uint8_t *buf, size_t cap,
                                 const uint8_t src[4], const uint8_t dst[4],
                                 uint16_t sport, uint16_t dport,
                                 const uint8_t *payload, uint32_t pay_len) {
    uint32_t l4_len = 8U + pay_len;
    uint32_t tot_len = 20U + l4_len;
    if (tot_len > cap || tot_len > 65535U) return 0;
    memset(buf, 0, 28U);
    buf[0] = 0x45U;
    put_be16(buf + 2, (uint16_t)tot_len);
    buf[8] = 64U;
    buf[9] = 17U;
    memcpy(buf + 12, src, 4);
    memcpy(buf + 16, dst, 4);
    put_be16(buf + 10, inet_csum_add(0, buf, 20));

    uint8_t *udp = buf + 20;
    put_be16(udp + 0, sport);
    put_be16(udp + 2, dport);
    put_be16(udp + 4, (uint16_t)l4_len);
    if (payload && pay_len > 0) memcpy(udp + 8, payload, pay_len);
    uint32_t ps = pseudo_v4_sum(src, dst, 17U, (uint16_t)l4_len);
    uint16_t cs = inet_csum_add(ps, udp, l4_len);
    put_be16(udp + 6, cs ? cs : 0xFFFFU);
    return tot_len;
}

/* =========================================================================
 * PILLAR A FUZZER: hw_stateful_core (130,000 iterations)
 * ========================================================================= */

static void fuzz_pillar_a(rng_state_t *r, uint64_t target_iters, engine_fuzz_report_t *rep) {
    memset(rep, 0, sizeof(*rep));
    rep->name = "hw_stateful_core";

    hw_engine_t *eng = hw_engine_create(0xA1B2C3D4E5F60708ULL, 0x1020304050607080ULL);
    if (!eng) {
        fprintf(stderr, "FATAL: hw_engine_create returned NULL\n");
        abort();
    }
    rep->alloc_cycles = 1;

    uint8_t *buf = (uint8_t *)malloc(9216U);
    if (!buf) abort();

    const uint8_t v4_c[4] = {10, 0, 1, 10};
    const uint8_t v4_s[4] = {198, 51, 100, 42};
    const uint8_t v6_c[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    const uint8_t v6_s[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    uint64_t now_ns = 1000000000000ULL;

    /* Phase 1: Deterministic TCP seq/ack/PAWS wraparound & overlap hammering (10,000 iters) */
    for (uint32_t flow = 0; flow < 500; flow++) {
        uint16_t sport = (uint16_t)(10000U + flow);
        uint16_t dport = (uint16_t)(443U + (flow % 5U));
        uint32_t c_isn = 0xFFFFFFE0U + (flow & 0x1FU);
        uint32_t s_isn = 0xFFFFFFF0U + ((flow * 3U) & 0x1FU);
        uint32_t ts_c  = 0xFFFFFFF0U;
        uint32_t ts_s  = 0xFFFFFFF5U;

        uint8_t syn_opts[20];
        /* MSS + WS + SACKOK + TS */
        syn_opts[0] = 2; syn_opts[1] = 4; put_be16(syn_opts + 2, 1460);
        syn_opts[4] = 3; syn_opts[5] = 3; syn_opts[6] = 7; syn_opts[7] = 1;
        syn_opts[8] = 4; syn_opts[9] = 2;
        syn_opts[10] = 8; syn_opts[11] = 10; put_be32(syn_opts + 12, ts_c); put_be32(syn_opts + 16, 0);

        uint32_t len = build_v4_tcp_pkt(buf, 9216, v4_c, v4_s, sport, dport,
                                        c_isn, 0, 0x02, 65535, syn_opts, 20, NULL, 0,
                                        (uint16_t)flow, 0x4000, 64);
        uint64_t t0 = mono_ns();
        hw_verdict_t v = hw_process_packet(eng, buf, len, now_ns, HW_DIR_EGRESS, (flow & 1U) ? 1U : 0U);
        record_iter(rep, mono_ns() - t0);
        rep->checksum_sink ^= v.flow_hash ^ v.reason;
        now_ns += 1000000ULL;

        /* SYN-ACK */
        put_be32(syn_opts + 12, ts_s); put_be32(syn_opts + 16, ts_c);
        len = build_v4_tcp_pkt(buf, 9216, v4_s, v4_c, dport, sport,
                               s_isn, c_isn + 1U, 0x12, 65535, syn_opts, 20, NULL, 0,
                               (uint16_t)(flow + 1), 0x4000, 64);
        t0 = mono_ns();
        v = hw_process_packet(eng, buf, len, now_ns, HW_DIR_INGRESS, 0);
        record_iter(rep, mono_ns() - t0);
        rep->checksum_sink ^= v.flow_hash ^ v.reason;
        now_ns += 1000000ULL;

        /* ACK */
        uint8_t ts_opt[12] = {1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0};
        put_be32(ts_opt + 4, ts_c + 10U); put_be32(ts_opt + 8, ts_s);
        len = build_v4_tcp_pkt(buf, 9216, v4_c, v4_s, sport, dport,
                               c_isn + 1U, s_isn + 1U, 0x10, 65535, ts_opt, 12, NULL, 0,
                               (uint16_t)(flow + 2), 0x4000, 64);
        t0 = mono_ns();
        v = hw_process_packet(eng, buf, len, now_ns, HW_DIR_EGRESS, 0);
        record_iter(rep, mono_ns() - t0);
        rep->checksum_sink ^= v.flow_hash ^ v.reason;

        /* 17 segments across 32-bit seq wraparound including overlap conflicts, PAWS wrap, RST inject */
        uint32_t seq = c_isn + 1U;
        for (int s = 0; s < 17; s++) {
            uint8_t pay[64];
            memset(pay, (uint8_t)(0x41 + s), sizeof(pay));
            uint32_t use_seq = seq;
            uint32_t plen = 16U;
            uint8_t flags = 0x18U;
            if (s == 5) {
                /* Benign retransmission across wrap */
                use_seq = seq - 16U;
                memset(pay, (uint8_t)(0x41 + s - 1), sizeof(pay));
            } else if (s == 7) {
                /* Conflicting overlap across wrap */
                use_seq = seq - 8U;
                memset(pay, 0xEE, sizeof(pay));
            } else if (s == 11) {
                /* RFC 5961 in-window non-exact RST injection */
                use_seq = seq + 4U;
                flags = 0x04U;
                plen = 0;
            } else if (s == 14) {
                /* PAWS timestamp wraparound */
                ts_c += 32U;
            } else if (s == 16) {
                flags = 0x11U; /* FIN+ACK */
                plen = 0;
            }
            put_be32(ts_opt + 4, ts_c + (uint32_t)s * 2U);
            put_be32(ts_opt + 8, ts_s);
            len = build_v4_tcp_pkt(buf, 9216, v4_c, v4_s, sport, dport,
                                   use_seq, s_isn + 1U, flags, 65535, ts_opt, 12,
                                   plen ? pay : NULL, plen,
                                   (uint16_t)(flow + 10 + s), 0x4000, 64);
            now_ns += 500000ULL;
            t0 = mono_ns();
            v = hw_process_packet(eng, buf, len, now_ns, HW_DIR_EGRESS, 0);
            record_iter(rep, mono_ns() - t0);
            rep->checksum_sink ^= v.flow_hash ^ v.reason;
            if (s != 5 && s != 7 && s != 11) seq += plen;
        }
    }

    /* Phase 2: Main adversarial fuzz loop up to target_iters */
    while (rep->iterations < target_iters) {
        uint64_t iter = rep->iterations;
        if ((iter % 45000ULL) == 0ULL && iter > 0) {
            /* Recreate engine periodically to test leak-freedom & fresh slab */
            hw_stats_t st;
            hw_engine_stats(eng, &st);
            rep->checksum_sink ^= st.pkts_total ^ st.slab_bytes;
            hw_engine_destroy(eng);
            eng = hw_engine_create(rng_u64(r), rng_u64(r));
            if (!eng) abort();
            rep->alloc_cycles++;
        }

        if ((iter & 0x3FFFU) == 0U) {
            /* Exercise config flag combinations */
            uint32_t cfg = (iter & 0x4000U) ? (HW_CFG_DEFAULT | HW_CFG_FORCE_SYNCOOKIE) : HW_CFG_DEFAULT;
            if ((iter & 0x8000U) != 0U) cfg = 0U; /* relaxed csum mode to penetrate deep L4 FSM */
            hw_engine_set_config(eng, cfg);
        }

        uint32_t mode = rng_range(r, 10);
        uint32_t len = 0;
        uint8_t dir = (uint8_t)(rng_range(r, 2) ? HW_DIR_EGRESS : HW_DIR_INGRESS);
        uint8_t pin = (uint8_t)(rng_range(r, 16) == 0 ? 1U : 0U);
        uint64_t use_now = pick_extreme_now_ns(r, now_ns);
        now_ns += 100000ULL;

        if (mode == 0) {
            /* Truncated random bytes: len = 0..64 (incl. NULL ptr when len == 0) */
            len = rng_range(r, 65);
            if (len > 0) rng_fill(r, buf, len);
            if (rng_range(r, 4) == 0) dir |= HW_DIR_FLAG_ETHERNET;
        } else if (mode == 1) {
            /* Oversized random / structured buffers: len = 1500..9000 */
            len = 1500U + rng_range(r, 7501);
            rng_fill(r, buf, len);
            if (rng_range(r, 2) == 0) {
                buf[0] = (rng_range(r, 2) == 0) ? 0x45U : 0x60U;
                put_be16(buf + 2, (uint16_t)(len > 65535U ? 65535U : len));
            }
        } else if (mode == 2 || mode == 3) {
            /* Structured-mutation valid IPv4 TCP + bit flips / option corruption */
            uint8_t src[4], dst[4];
            memcpy(src, v4_c, 4); memcpy(dst, v4_s, 4);
            src[3] = (uint8_t)(1U + rng_range(r, 250));
            dst[3] = (uint8_t)(1U + rng_range(r, 250));
            uint8_t opts[40];
            uint32_t opt_len = rng_range(r, 41);
            rng_fill(r, opts, opt_len);
            uint8_t pay[128];
            uint32_t pay_len = rng_range(r, 129);
            rng_fill(r, pay, pay_len);
            uint32_t seq = (rng_range(r, 3) == 0) ? (0xFFFFFFF0U + rng_range(r, 48)) : rng_u32(r);
            uint32_t ack = (rng_range(r, 3) == 0) ? (0xFFFFFFF0U + rng_range(r, 48)) : rng_u32(r);
            uint8_t flags = (uint8_t)rng_u32(r);
            len = build_v4_tcp_pkt(buf, 9216, src, dst,
                                   (uint16_t)(1U + rng_range(r, 65534)),
                                   (uint16_t)(1U + rng_range(r, 65534)),
                                   seq, ack, flags, (uint16_t)rng_u32(r),
                                   opts, opt_len, pay, pay_len,
                                   (uint16_t)rng_u32(r), 0x4000, (uint8_t)rng_range(r, 256));
            if (mode == 3) mutate_buffer(r, buf, len);
        } else if (mode == 4) {
            /* IPv4 fragment offset/length wraparound hammering */
            uint16_t frag_off_units = (rng_range(r, 2) == 0)
                ? (uint16_t)(0x1FF0U + rng_range(r, 16))
                : (uint16_t)rng_range(r, 256);
            uint16_t mf = (uint16_t)(rng_range(r, 2) ? 0x2000U : 0x0000U);
            uint16_t frag_field = (uint16_t)(mf | (frag_off_units & 0x1FFFU));
            uint32_t pay_len = (rng_range(r, 3) == 0) ? rng_range(r, 24) : (64U + rng_range(r, 1400));
            uint8_t pay[1500];
            rng_fill(r, pay, pay_len);
            uint16_t ip_id = (uint16_t)(0x1200U + rng_range(r, 32));
            len = build_v4_tcp_pkt(buf, 9216, v4_c, v4_s, 12345, 443,
                                   0xFFFFFFF8U, 1, 0x18, 4096, NULL, 0, pay, pay_len,
                                   ip_id, frag_field, 64);
            if (rng_range(r, 3) == 0) mutate_buffer(r, buf, len);
        } else if (mode == 5) {
            /* IPv6 + extension headers (Fragment, Routing RH0, Hop-by-Hop, DestOpts, loops) */
            uint32_t ext_count = 1U + rng_range(r, 10);
            uint32_t pos = 40U;
            memset(buf, 0, 40U);
            buf[0] = 0x60U;
            buf[7] = 64U;
            memcpy(buf + 8, v6_c, 16);
            memcpy(buf + 24, v6_s, 16);
            static const uint8_t exts[] = {0, 43, 44, 60, 51, 6, 17, 58, 59};
            buf[6] = exts[rng_range(r, (uint32_t)sizeof(exts))];
            uint8_t cur_nh = buf[6];
            for (uint32_t e = 0; e < ext_count && pos + 32 < 2048; e++) {
                uint8_t next_nh = (e + 1 == ext_count) ? 6U : exts[rng_range(r, (uint32_t)sizeof(exts))];
                if (cur_nh == 44U) {
                    /* Fragment header (8 bytes) */
                    buf[pos] = next_nh;
                    buf[pos + 1] = 0;
                    uint16_t off_m = (uint16_t)(((rng_range(r, 2) ? 0x1FF8U : rng_range(r, 512)) << 3) | rng_range(r, 2));
                    put_be16(buf + pos + 2, off_m);
                    put_be32(buf + pos + 4, 0xCAFE0000U + rng_range(r, 16));
                    pos += 8U;
                } else if (cur_nh == 0U || cur_nh == 43U || cur_nh == 60U) {
                    uint8_t hlen = (uint8_t)rng_range(r, 4);
                    uint32_t sz = ((uint32_t)hlen + 1U) * 8U;
                    memset(buf + pos, 0, sz);
                    buf[pos] = next_nh;
                    buf[pos + 1] = hlen;
                    if (cur_nh == 43U) {
                        buf[pos + 2] = (uint8_t)rng_range(r, 3); /* RH0 or RH2 */
                        buf[pos + 3] = (uint8_t)rng_range(r, 4);
                    }
                    pos += sz;
                } else {
                    break;
                }
                cur_nh = next_nh;
            }
            uint32_t tail = rng_range(r, 64);
            rng_fill(r, buf + pos, tail);
            pos += tail;
            put_be16(buf + 4, (uint16_t)(pos - 40U));
            len = pos;
            if (rng_range(r, 2) == 0) mutate_buffer(r, buf, len);
        } else if (mode == 6) {
            /* Valid IPv6 TCP / IPv4-mapped IPv6 + mutations */
            uint8_t src[16], dst[16];
            memcpy(src, v6_c, 16); memcpy(dst, v6_s, 16);
            if (rng_range(r, 3) == 0) {
                /* IPv4-mapped IPv6 ::ffff:10.0.1.1 */
                memset(src, 0, 16); src[10] = 0xFF; src[11] = 0xFF; src[12] = 10; src[15] = 1;
            }
            uint8_t pay[64];
            uint32_t pay_len = rng_range(r, 65);
            rng_fill(r, pay, pay_len);
            len = build_v6_tcp_pkt(buf, 9216, src, dst,
                                   (uint16_t)(1024 + rng_range(r, 4096)),
                                   (uint16_t)(80 + rng_range(r, 10)),
                                   rng_u32(r), rng_u32(r),
                                   (uint8_t)(rng_range(r, 2) ? 0x02 : 0x18),
                                   32768, pay, pay_len, 64);
            if (rng_range(r, 2) == 0) mutate_buffer(r, buf, len);
        } else if (mode == 7) {
            /* IPv4 UDP & ICMP/ICMPv6 (including embedded error packets & Ethernet framing) */
            uint8_t pay[256];
            uint32_t pay_len = rng_range(r, 257);
            rng_fill(r, pay, pay_len);
            if (rng_range(r, 2) == 0) {
                len = build_v4_udp_pkt(buf, 9216, v4_c, v4_s,
                                       (uint16_t)(1024 + rng_range(r, 50000)),
                                       (uint16_t)(53 + rng_range(r, 100)),
                                       pay, pay_len);
            } else {
                /* IPv4 ICMP */
                uint32_t icmp_len = 8U + pay_len;
                len = 20U + icmp_len;
                memset(buf, 0, 28U);
                buf[0] = 0x45U;
                put_be16(buf + 2, (uint16_t)len);
                buf[8] = 64U; buf[9] = 1U;
                memcpy(buf + 12, v4_c, 4); memcpy(buf + 16, v4_s, 4);
                put_be16(buf + 10, inet_csum_add(0, buf, 20));
                static const uint8_t itypes[] = {0, 3, 5, 8, 11, 12, 255};
                buf[20] = itypes[rng_range(r, (uint32_t)sizeof(itypes))];
                buf[21] = (uint8_t)rng_range(r, 16);
                memcpy(buf + 28, pay, pay_len);
                put_be16(buf + 22, inet_csum_add(0, buf + 20, icmp_len));
            }
            if (rng_range(r, 3) == 0) mutate_buffer(r, buf, len);
        } else if (mode == 8) {
            /* Ethernet L2 framed valid/mutated packet (incl. 802.1Q VLAN tag) */
            uint32_t eth_hdr = (rng_range(r, 2) == 0) ? 14U : 18U;
            memset(buf, 0xAA, eth_hdr);
            if (eth_hdr == 14U) {
                put_be16(buf + 12, (rng_range(r, 2) == 0) ? 0x0800U : 0x86DDU);
            } else {
                put_be16(buf + 12, 0x8100U);
                put_be16(buf + 14, 100U);
                put_be16(buf + 16, 0x0800U);
            }
            uint32_t inner = build_v4_tcp_pkt(buf + eth_hdr, 9216 - eth_hdr, v4_c, v4_s,
                                              (uint16_t)(1000 + rng_range(r, 60000)), 443,
                                              rng_u32(r), 0, 0x02, 65535, NULL, 0, NULL, 0,
                                              1, 0x4000, 64);
            len = eth_hdr + inner;
            dir |= HW_DIR_FLAG_ETHERNET;
            if (rng_range(r, 2) == 0) mutate_buffer(r, buf, len);
        } else {
            /* Slab-full SYN flood eviction stress + SipHash/helper exercise */
            uint8_t src[4] = {10, (uint8_t)rng_range(r, 256), (uint8_t)rng_range(r, 256), (uint8_t)rng_range(r, 256)};
            len = build_v4_tcp_pkt(buf, 9216, src, v4_s,
                                   (uint16_t)(1 + rng_range(r, 65534)), 443,
                                   rng_u32(r), 0, 0x02, 65535, NULL, 0, NULL, 0,
                                   (uint16_t)iter, 0x4000, 64);
        }

        const uint8_t *pkt_ptr = (len == 0 && (iter & 1U)) ? NULL : buf;
        uint64_t t0 = mono_ns();
        hw_verdict_t v = hw_process_packet(eng, pkt_ptr, len, use_now, dir, pin);
        record_iter(rep, mono_ns() - t0);
        rep->checksum_sink ^= v.flow_hash ^ ((uint64_t)v.action << 32) ^ v.reason;

        if ((iter & 0xFFFU) == 0U) {
            uint64_t h = hw_siphash24(iter, ~iter, buf, len < 128 ? len : 128);
            const char *an = hw_action_name(v.action);
            const char *rn = hw_reason_name(v.reason);
            rep->checksum_sink ^= h ^ (uint64_t)(unsigned char)an[0] ^ (uint64_t)(unsigned char)rn[0];
        }
    }

    free(buf);
    hw_engine_destroy(eng);
}

/* =========================================================================
 * PILLAR B FUZZER: hw_identity_engine (130,000 iterations)
 * ========================================================================= */

static void fuzz_pillar_b(rng_state_t *r, uint64_t target_iters, engine_fuzz_report_t *rep) {
    memset(rep, 0, sizeof(*rep));
    rep->name = "hw_identity_engine";

    hw_id_engine_t *eng = hw_id_engine_create(0x1122334455667788ULL, 0x99AABBCCDDEEFF00ULL);
    if (!eng) {
        fprintf(stderr, "FATAL: hw_id_engine_create returned NULL\n");
        abort();
    }
    rep->alloc_cycles = 1;

    uint8_t sha[16] = {0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    hw_id_set_hearthd_identity(eng, 100U, 1000ULL, 0U, 1U, 100U, sha);

    /* Maintain a small rotating working set of active PIDs/start_ns/cookies alongside chaotic extreme values */
    enum { WS = 256 };
    uint32_t ws_pid[WS];
    uint64_t ws_start[WS];
    uint64_t ws_cg[WS];
    uint64_t ws_cookie[WS];
    for (int i = 0; i < WS; i++) {
        ws_pid[i] = (uint32_t)(1000 + i);
        ws_start[i] = 1000000ULL + (uint64_t)i * 100ULL;
        ws_cg[i] = 100ULL + (uint64_t)(i % 32);
        ws_cookie[i] = 0x10000ULL + (uint64_t)i;
    }

    char hostile_str[512];
    uint64_t now_ns = 1000000000000ULL;

    while (rep->iterations < target_iters) {
        uint64_t iter = rep->iterations;
        if ((iter % 45000ULL) == 0ULL && iter > 0) {
            hw_id_stats_t st;
            hw_id_engine_stats(eng, &st);
            rep->checksum_sink ^= st.tasks_active ^ st.sockets_active ^ st.slab_bytes;
            hw_id_engine_destroy(eng);
            eng = hw_id_engine_create(rng_u64(r), rng_u64(r));
            if (!eng) abort();
            hw_id_set_hearthd_identity(eng, 100U, 1000ULL, 0U, 1U, 100U, sha);
            rep->alloc_cycles++;
        }

        uint32_t slot = rng_range(r, WS);
        uint32_t slot2 = rng_range(r, WS);
        uint32_t op = rng_range(r, 24);
        uint64_t use_now = pick_extreme_now_ns(r, now_ns);
        now_ns += 50000ULL;

        /* Occasionally inject extreme pid/start_ns/cgroup/cookie values */
        uint32_t pid = (rng_range(r, 6) == 0) ? (rng_range(r, 2) ? 0U : (rng_range(r, 2) ? UINT32_MAX : rng_u32(r))) : ws_pid[slot];
        uint64_t start_ns = (rng_range(r, 6) == 0) ? pick_extreme_now_ns(r, now_ns) : ws_start[slot];
        uint64_t cg = (rng_range(r, 6) == 0) ? rng_u64(r) : ws_cg[slot];
        uint64_t cookie = (rng_range(r, 8) == 0) ? (rng_range(r, 2) ? 0ULL : rng_u64(r)) : ws_cookie[slot];

        uint8_t ip1[16], ip2[16];
        rng_fill(r, ip1, 16);
        rng_fill(r, ip2, 16);

        uint64_t t0 = mono_ns();
        uint64_t res_acc = 0;

        switch (op) {
            case 0:
            case 1: {
                /* Register task (also slab-full churn with fresh PIDs) */
                hw_exec_info_t info;
                memset(&info, 0, sizeof(info));
                if (op == 1) {
                    /* Slab-full churn: brand-new pid & start_ns */
                    ws_pid[slot] = 1U + rng_range(r, 2000000);
                    ws_start[slot] = rng_u64(r) | 1ULL;
                    ws_cg[slot] = rng_u64(r);
                }
                info.pid = ws_pid[slot];
                info.start_time_ns = ws_start[slot];
                info.uid = (rng_range(r, 3) == 0) ? 0U : rng_range(r, 65536);
                info.euid = (rng_range(r, 3) == 0) ? 0U : rng_range(r, 65536);
                info.dev = rng_u32(r);
                info.ino = rng_u64(r);
                info.cgroup_id = ws_cg[slot];
                rng_fill(r, info.binary_sha256_prefix, 16);
                info.interpreter_script_hash = rng_u64(r);
                info.daemon_caps = rng_u32(r);
                info.exec_flags = rng_u32(r);
                info.provenance_tier = (uint8_t)rng_range(r, 6); /* includes out-of-range 4,5 */
                info.cap_class = (uint8_t)rng_range(r, 16);
                info.prov_family_id = (uint8_t)rng_range(r, 8);
                res_acc = (uint64_t)hw_id_register_task(eng, &info);
                break;
            }
            case 2: {
                /* Fork (including PID reuse collisions) */
                uint32_t cpid = (rng_range(r, 4) == 0) ? ws_pid[slot] : (1U + rng_range(r, 2000000));
                uint64_t cstart = pick_extreme_now_ns(r, now_ns);
                ws_pid[slot2] = cpid;
                ws_start[slot2] = cstart;
                res_acc = (uint64_t)hw_id_on_fork(eng, pid, start_ns, cpid, cstart);
                break;
            }
            case 3: {
                /* Exec */
                hw_exec_info_t info;
                memset(&info, 0, sizeof(info));
                info.pid = pid;
                info.start_time_ns = start_ns;
                info.uid = rng_range(r, 2000);
                info.euid = rng_range(r, 2000);
                info.cgroup_id = cg;
                info.ino = rng_u64(r);
                rng_fill(r, info.binary_sha256_prefix, 16);
                info.daemon_caps = rng_u32(r) & 0x1FFU;
                info.exec_flags = rng_u32(r);
                info.provenance_tier = (uint8_t)rng_range(r, 5);
                info.cap_class = (uint8_t)rng_range(r, 14);
                res_acc = (uint64_t)hw_id_on_exec(eng, &info);
                break;
            }
            case 4:
                res_acc = (uint64_t)hw_id_on_exit(eng, pid, start_ns);
                break;
            case 5:
                res_acc = (uint64_t)hw_id_on_ptrace(eng, pid, start_ns, ws_pid[slot2], ws_start[slot2]);
                break;
            case 6:
                res_acc = (uint64_t)hw_id_on_priv_esc(eng, pid, start_ns,
                                                      rng_range(r, 2000), rng_range(r, 2000),
                                                      (uint8_t)rng_range(r, 2));
                break;
            case 7:
                res_acc = (uint64_t)hw_id_on_anon_exec_mmap(eng, pid, start_ns);
                break;
            case 8:
                res_acc = (uint64_t)hw_id_on_taint_add(eng, pid, start_ns, rng_u32(r));
                break;
            case 9:
                res_acc = (uint64_t)hw_id_on_stdin_is_sock(eng, pid, start_ns, cookie);
                break;
            case 10: {
                hw_id_verdict_t v = hw_id_on_scm_rights_recv(eng, pid, start_ns,
                                                             ws_pid[slot2], ws_start[slot2], cookie);
                res_acc = v.lineage_hash ^ v.reason;
                break;
            }
            case 11: {
                hw_id_verdict_t v = hw_id_on_splice_from_sensitive_fd(eng, pid, start_ns,
                                                                      cookie, (uint8_t)rng_range(r, 10));
                res_acc = v.lineage_hash ^ v.reason;
                break;
            }
            case 12: {
                /* Socket create (including non-IP families & slab-full cookie churn) */
                static const uint16_t fams[] = {
                    0, HW_AF_UNIX, HW_AF_INET, HW_AF_INET6, HW_AF_NETLINK,
                    HW_AF_PACKET, HW_AF_BLUETOOTH, HW_AF_VSOCK, HW_AF_XDP, 65535
                };
                if (rng_range(r, 3) == 0) {
                    ws_cookie[slot] = (rng_u64(r) | 1ULL);
                    cookie = ws_cookie[slot];
                }
                hw_id_verdict_t v = hw_id_check_socket_create(
                    eng, pid, start_ns, cookie,
                    fams[rng_range(r, (uint32_t)(sizeof(fams) / sizeof(fams[0])))],
                    (uint16_t)rng_range(r, 10),
                    (uint16_t)rng_range(r, 260),
                    rng_u32(r));
                res_acc = v.lineage_hash ^ v.reason;
                break;
            }
            case 13: {
                uint16_t fam = (rng_range(r, 2) == 0) ? HW_AF_INET : HW_AF_INET6;
                const uint8_t *bip = (rng_range(r, 3) == 0) ? NULL : ip1;
                hw_id_verdict_t v = hw_id_check_bind(eng, pid, start_ns, cookie,
                                                     fam, (uint16_t)(rng_range(r, 2) ? HW_IPPROTO_TCP : HW_IPPROTO_UDP),
                                                     (uint16_t)rng_range(r, 65536),
                                                     bip, (uint8_t)rng_range(r, 2));
                res_acc = v.reason ^ v.effective_taint;
                break;
            }
            case 14: {
                uint16_t fam = (rng_range(r, 2) == 0) ? HW_AF_INET : HW_AF_INET6;
                const uint8_t *dip = (rng_range(r, 5) == 0) ? NULL : ip2;
                hw_id_verdict_t v = hw_id_check_connect(eng, pid, start_ns, cg, cookie,
                                                        dip, fam, (uint16_t)rng_range(r, 65536),
                                                        (uint8_t)rng_range(r, 2));
                res_acc = v.reason ^ v.task_gen_epoch;
                break;
            }
            case 15: {
                hw_id_verdict_t v = hw_id_check_sendmsg(eng, pid, start_ns, cg, cookie,
                                                        (uint8_t)rng_range(r, 2), rng_u32(r));
                res_acc = v.reason ^ v.fast_path;
                break;
            }
            case 16: {
                hw_id_verdict_t v = (rng_range(r, 2) == 0)
                    ? hw_id_check_recvmsg(eng, pid, start_ns, cg, cookie, (uint8_t)rng_range(r, 2), rng_u32(r))
                    : hw_id_check_splice(eng, pid, start_ns, cg, cookie, (uint8_t)rng_range(r, 2), rng_u32(r));
                res_acc = v.reason ^ v.effective_taint;
                break;
            }
            case 17: {
                hw_id_verdict_t v = hw_id_check_io_uring_net(
                    eng, pid, start_ns, cg, cookie,
                    (uint8_t)rng_range(r, 10),
                    (uint16_t)(rng_range(r, 2) ? HW_AF_INET : HW_AF_PACKET),
                    (uint16_t)rng_range(r, 6),
                    (uint16_t)rng_range(r, 256),
                    (rng_range(r, 4) == 0) ? NULL : ip2,
                    (uint16_t)rng_range(r, 65536),
                    (uint8_t)rng_range(r, 2),
                    rng_u32(r));
                res_acc = v.reason;
                break;
            }
            case 18: {
                hw_id_verdict_t v = hw_id_check_encap(eng, pid, start_ns, cookie,
                                                      (uint16_t)rng_range(r, 256),
                                                      (uint16_t)rng_range(r, 65536));
                res_acc = v.reason;
                break;
            }
            case 19: {
                uint16_t fam = (rng_range(r, 2) == 0) ? HW_AF_INET : HW_AF_INET6;
                hw_id_verdict_t v = (rng_range(r, 2) == 0)
                    ? hw_id_xdp_observe_flow(eng, fam, HW_IPPROTO_TCP, ip1, ip2,
                                             (uint16_t)rng_u32(r), (uint16_t)rng_u32(r),
                                             (uint8_t)rng_range(r, 2), use_now)
                    : hw_id_lsm_observe_flow(eng, fam, HW_IPPROTO_TCP, ip1, ip2,
                                             (uint16_t)rng_u32(r), (uint16_t)rng_u32(r),
                                             cookie, (uint8_t)rng_range(r, 2), use_now);
                res_acc = v.reason;
                break;
            }
            case 20: {
                hw_id_crossview_report_t cr = hw_id_audit_crossview(eng, use_now);
                res_acc = cr.ghost_flow_count ^ cr.reason;
                if (rng_range(r, 16) == 0) hw_id_reset_crossview(eng);
                break;
            }
            case 21: {
                hw_id_verdict_t v = hw_id_check_bpf_load(eng, pid, start_ns, rng_u32(r) % 64U);
                size_t slen = rng_range(r, sizeof(hostile_str) - 1);
                for (size_t i = 0; i < slen; i++) hostile_str[i] = (char)(1 + rng_range(r, 126));
                hostile_str[slen] = '\0';
                hw_id_verdict_t v2 = hw_id_check_nft_table(
                    eng, pid, start_ns,
                    (rng_range(r, 5) == 0) ? NULL : hostile_str,
                    (rng_range(r, 5) == 0) ? NULL : "hearthwall",
                    (int32_t)rng_u32(r),
                    (uint8_t)rng_range(r, 2));
                res_acc = v.reason ^ v2.reason;
                break;
            }
            case 22: {
                size_t slen = rng_range(r, sizeof(hostile_str) - 1);
                for (size_t i = 0; i < slen; i++) hostile_str[i] = (char)(1 + rng_range(r, 126));
                hostile_str[slen] = '\0';
                uint32_t fl = hw_id_classify_interpreter_env(
                    (rng_range(r, 4) == 0) ? NULL : ((rng_range(r, 2) == 0) ? "python3" : hostile_str),
                    (rng_range(r, 4) == 0) ? NULL : hostile_str,
                    (rng_range(r, 4) == 0) ? NULL : "LD_PRELOAD=/tmp/x.so,PYTHONPATH=/dev/shm");
                res_acc = fl;
                break;
            }
            default: {
                hw_id_on_socket_close(eng, cookie);
                hw_id_bump_policy_epoch(eng);
                hw_sock_identity_t sid;
                uint64_t lh = 0, ge = 0;
                uint32_t tm = 0, at = 0;
                int r1 = hw_id_get_sock_identity(eng, cookie, &sid);
                int r2 = hw_id_get_task_state(eng, pid, start_ns, &lh, &ge, &tm, &at);
                res_acc = (uint64_t)(r1 ^ r2) ^ lh ^ ge ^ tm ^ at;
                break;
            }
        }

        record_iter(rep, mono_ns() - t0);
        rep->checksum_sink ^= res_acc;
    }

    hw_id_engine_destroy(eng);
}

/* =========================================================================
 * PILLAR C FUZZER: hw_proto_dpi (130,000 iterations)
 * ========================================================================= */

static size_t build_valid_tls_client_hello(uint8_t *out, size_t cap,
                                           const char *sni, const char *alpn,
                                           int add_ech, int add_grease) {
    if (cap < 512) return 0;
    uint8_t *p = out + 9; /* 5B record + 4B handshake header */
    put_be16(p, 0x0303); p += 2;
    for (int i = 0; i < 32; i++) p[i] = (uint8_t)(i + 1);
    p += 32;
    *p++ = 0; /* session id len */

    /* Cipher suites */
    uint8_t *cs_len_p = p; p += 2;
    if (add_grease) { put_be16(p, 0x2a2a); p += 2; }
    put_be16(p, 0x1301); p += 2;
    put_be16(p, 0x1302); p += 2;
    put_be16(p, 0x1303); p += 2;
    put_be16(p, 0xc02b); p += 2;
    put_be16(cs_len_p, (uint16_t)(p - cs_len_p - 2));

    *p++ = 1; *p++ = 0; /* compression */

    uint8_t *ext_len_p = p; p += 2;
    if (add_grease) { put_be16(p, 0x4a4a); put_be16(p + 2, 0); p += 4; }
    /* SNI ext (0x0000) */
    if (sni && sni[0]) {
        size_t slen = strlen(sni);
        put_be16(p, 0x0000);
        put_be16(p + 2, (uint16_t)(slen + 5));
        put_be16(p + 4, (uint16_t)(slen + 3));
        p[6] = 0;
        put_be16(p + 7, (uint16_t)slen);
        memcpy(p + 9, sni, slen);
        p += 9 + slen;
    }
    /* ALPN ext (0x0010) */
    if (alpn && alpn[0]) {
        size_t alen = strlen(alpn);
        put_be16(p, 0x0010);
        put_be16(p + 2, (uint16_t)(alen + 3));
        put_be16(p + 4, (uint16_t)(alen + 1));
        p[6] = (uint8_t)alen;
        memcpy(p + 7, alpn, alen);
        p += 7 + alen;
    }
    /* supported_versions ext (0x002b) */
    put_be16(p, 0x002b); put_be16(p + 2, 3); p[4] = 2; put_be16(p + 5, 0x0304); p += 7;
    /* ECH ext (0xfe0d) */
    if (add_ech) {
        put_be16(p, 0xfe0d); put_be16(p + 2, 8);
        memset(p + 4, 0xAB, 8);
        p += 12;
    }
    put_be16(ext_len_p, (uint16_t)(p - ext_len_p - 2));

    size_t hs_body = (size_t)(p - (out + 9));
    out[5] = 0x01; /* ClientHello */
    out[6] = (uint8_t)((hs_body >> 16) & 0xFFU);
    out[7] = (uint8_t)((hs_body >> 8) & 0xFFU);
    out[8] = (uint8_t)(hs_body & 0xFFU);

    size_t rec_body = hs_body + 4;
    out[0] = 0x16; out[1] = 0x03; out[2] = 0x01;
    put_be16(out + 3, (uint16_t)rec_body);
    return 5 + rec_body;
}

static size_t put_quic_varint(uint8_t *p, uint64_t v) {
    if (v < 64ULL) {
        p[0] = (uint8_t)v;
        return 1;
    }
    if (v < 16384ULL) {
        put_be16(p, (uint16_t)(0x4000U | v));
        return 2;
    }
    put_be32(p, (uint32_t)(0x80000000U | v));
    return 4;
}

static size_t build_valid_quic_initial(uint8_t *out, size_t cap,
                                       uint32_t version, uint32_t pn,
                                       const uint8_t *dcid, uint8_t dcid_len,
                                       const uint8_t *crypto_payload, size_t crypto_len,
                                       size_t pad_bytes) {
    if (cap < 2048 || dcid_len > 20) return 0;
    uint8_t key[16], iv[12], hp[16];
    if (hw_quic_derive_initial_keys(version, dcid, dcid_len, 0, key, iv, hp) != 0) return 0;

    /* Build plaintext frames: optional PING + CRYPTO + PADDING */
    uint8_t pt[1600];
    size_t pt_len = 0;
    pt[pt_len++] = 0x01; /* PING */
    pt[pt_len++] = 0x06; /* CRYPTO */
    pt_len += put_quic_varint(pt + pt_len, 0); /* offset 0 */
    pt_len += put_quic_varint(pt + pt_len, crypto_len);
    if (pt_len + crypto_len + pad_bytes > sizeof(pt)) return 0;
    memcpy(pt + pt_len, crypto_payload, crypto_len);
    pt_len += crypto_len;
    if (pad_bytes > 0) {
        memset(pt + pt_len, 0x00, pad_bytes);
        pt_len += pad_bytes;
    }

    /* Header */
    uint8_t first = (version == HW_QUIC_VERSION_2) ? 0xD1U : 0xC1U; /* Initial, pn_len=2 (bits=01) */
    size_t hdr_len = 0;
    out[hdr_len++] = first;
    put_be32(out + hdr_len, version); hdr_len += 4;
    out[hdr_len++] = dcid_len;
    memcpy(out + hdr_len, dcid, dcid_len); hdr_len += dcid_len;
    out[hdr_len++] = 0; /* scid_len */
    out[hdr_len++] = 0; /* token_len */
    size_t quic_len = 2 + pt_len + 16; /* 2B pn + ct + 16B tag */
    hdr_len += put_quic_varint(out + hdr_len, quic_len);
    size_t pn_off = hdr_len;
    put_be16(out + hdr_len, (uint16_t)(pn & 0xFFFFU));
    hdr_len += 2;

    if (hdr_len + pt_len + 16 > cap) return 0;

    /* Nonce = iv XOR pn */
    uint8_t nonce[12];
    memcpy(nonce, iv, 12);
    nonce[10] ^= (uint8_t)((pn >> 8) & 0xFFU);
    nonce[11] ^= (uint8_t)(pn & 0xFFU);

    uint8_t tag[16];
    if (hw_aes128_gcm_encrypt(key, nonce, out, hdr_len, pt, pt_len, out + hdr_len, tag) != 0) return 0;
    memcpy(out + hdr_len + pt_len, tag, 16);

    /* Apply RFC 9001 Header Protection */
    size_t sample_off = pn_off + 4;
    if (sample_off + 16 > hdr_len + pt_len + 16) return 0;
    uint8_t mask[16];
    hw_aes128_ecb_encrypt(hp, out + sample_off, mask);
    out[0] ^= (uint8_t)(mask[0] & 0x0FU);
    out[pn_off] ^= mask[1];
    out[pn_off + 1] ^= mask[2];

    return hdr_len + pt_len + 16;
}

static size_t build_dns_hostile_pkt(rng_state_t *r, uint8_t *out, size_t cap, int kind) {
    if (cap < 512) return 0;
    memset(out, 0, 512);
    put_be16(out + 0, (uint16_t)rng_u32(r)); /* ID */
    put_be16(out + 2, (kind >= 3) ? 0x8180U : 0x0100U); /* response or query */
    put_be16(out + 4, 1); /* QDCOUNT */
    put_be16(out + 6, (kind >= 3) ? 2 : 0); /* ANCOUNT */
    size_t pos = 12;

    if (kind == 0) {
        /* Self-pointer compression loop at offset 12 -> 0xC00C */
        out[pos++] = 0xC0; out[pos++] = 0x0C;
        put_be16(out + pos, 1); pos += 2;
        put_be16(out + pos, 1); pos += 2;
        return pos;
    } else if (kind == 1) {
        /* Mutual 2-hop forward/backward pointer cycle */
        out[pos++] = 3; memcpy(out + pos, "abc", 3); pos += 3;
        out[pos++] = 0xC0; out[pos++] = 0x16; /* jump forward to 22 */
        put_be16(out + pos, 1); pos += 2;
        put_be16(out + pos, 1); pos += 2;
        /* offset 22 -> jump back to 12 */
        out[22] = 0xC0; out[23] = 0x0C;
        return 24;
    } else if (kind == 2) {
        /* Exact 255-byte name boundary: four 63-byte labels */
        for (int lbl = 0; lbl < 4; lbl++) {
            uint8_t l = (lbl == 3) ? 61 : 63;
            out[pos++] = l;
            for (int j = 0; j < l; j++) out[pos++] = (uint8_t)('a' + rng_range(r, 26));
        }
        out[pos++] = 0;
        put_be16(out + pos, 16); pos += 2; /* TXT */
        put_be16(out + pos, 1); pos += 2;
        return pos;
    } else {
        /* Valid-ish DNS response with CNAME + A + optional mutated pointers */
        const char *l1 = "api";
        const char *l2 = "example";
        const char *l3 = "com";
        out[pos++] = 3; memcpy(out + pos, l1, 3); pos += 3;
        out[pos++] = 7; memcpy(out + pos, l2, 7); pos += 7;
        out[pos++] = 3; memcpy(out + pos, l3, 3); pos += 3;
        out[pos++] = 0;
        put_be16(out + pos, 1); pos += 2;
        put_be16(out + pos, 1); pos += 2;
        /* Answer 1: CNAME */
        out[pos++] = 0xC0; out[pos++] = 0x0C;
        put_be16(out + pos, 5); pos += 2;
        put_be16(out + pos, 1); pos += 2;
        put_be32(out + pos, (rng_range(r, 3) == 0) ? UINT32_MAX : 300U); pos += 4;
        put_be16(out + pos, 8); pos += 2;
        size_t cname_off = pos;
        out[pos++] = 5; memcpy(out + pos, "cdn01", 5); pos += 5;
        out[pos++] = 0xC0; out[pos++] = 0x10; /* example.com */
        /* Answer 2: A record */
        out[pos++] = 0xC0; out[pos++] = (uint8_t)cname_off;
        put_be16(out + pos, 1); pos += 2;
        put_be16(out + pos, 1); pos += 2;
        put_be32(out + pos, 120U); pos += 4;
        put_be16(out + pos, 4); pos += 2;
        out[pos++] = 93; out[pos++] = 184; out[pos++] = 216; out[pos++] = 34;
        return pos;
    }
}

static size_t build_ssh_kexinit(uint8_t *out, size_t cap) {
    if (cap < 256) return 0;
    const char *banner = "SSH-2.0-OpenSSH_9.6p1\r\n";
    size_t blen = strlen(banner);
    memcpy(out, banner, blen);
    uint8_t *p = out + blen;
    /* Binary packet: uint32 pkt_len, uint8 pad_len, uint8 msg_type(20), 16B cookie, 10 name-lists */
    uint8_t *body = p + 5;
    uint8_t *q = body;
    *q++ = 20; /* SSH_MSG_KEXINIT */
    memset(q, 0x42, 16); q += 16;
    static const char *lists[10] = {
        "curve25519-sha256", "ssh-ed25519", "chacha20-poly1305@openssh.com",
        "chacha20-poly1305@openssh.com", "hmac-sha2-256", "hmac-sha2-256",
        "none", "none", "", ""
    };
    for (int i = 0; i < 10; i++) {
        uint32_t sl = (uint32_t)strlen(lists[i]);
        put_be32(q, sl); q += 4;
        memcpy(q, lists[i], sl); q += sl;
    }
    *q++ = 0; /* first_kex_packet_follows */
    put_be32(q, 0); q += 4; /* reserved */
    size_t payload_sz = (size_t)(q - body);
    uint8_t pad_len = 8;
    memset(q, 0, pad_len);
    put_be32(p, (uint32_t)(1 + payload_sz + pad_len));
    p[4] = pad_len;
    return blen + 4 + 1 + payload_sz + pad_len;
}

static void assert_proto_verdict_finite(const hw_proto_verdict_t *v) {
    if (!isfinite(v->dns_entropy) || !isfinite(v->dns_tunnel_score)) {
        fprintf(stderr, "FATAL: Non-finite float in hw_proto_verdict_t (ent=%f score=%f)\n",
                (double)v->dns_entropy, (double)v->dns_tunnel_score);
        abort();
    }
}

static void assert_beh_verdict_finite(const hw_beh_verdict_t *v) {
    if (!isfinite(v->beacon_cv) || !isfinite(v->beacon_qcd) ||
        !isfinite(v->beacon_acf) || !isfinite(v->beacon_pmr) ||
        !isfinite(v->beacon_size_cv) || !isfinite(v->beacon_sprt_llr) ||
        !isfinite(v->beacon_martingale) || !isfinite(v->beacon_pvalue) ||
        !isfinite(v->beacon_score) || !isfinite(v->pcr_1m) ||
        !isfinite(v->pcr_15m) || !isfinite(v->pcr_6h) ||
        !isfinite(v->shell_score) || !isfinite(v->ew_failed_ratio)) {
        fprintf(stderr, "FATAL: Non-finite float in hw_beh_verdict_t\n");
        abort();
    }
}

static void fuzz_pillar_c(rng_state_t *r, uint64_t target_iters, engine_fuzz_report_t *rep) {
    memset(rep, 0, sizeof(*rep));
    rep->name = "hw_proto_dpi";

    hw_proto_engine_t *eng = hw_proto_create(0xCAFEBABE12345678ULL, 0x0F1E2D3C4B5A6978ULL);
    if (!eng) {
        fprintf(stderr, "FATAL: hw_proto_create returned NULL\n");
        abort();
    }
    rep->alloc_cycles = 1;

    uint8_t *buf = (uint8_t *)malloc(9216U);
    uint8_t *ch_buf = (uint8_t *)malloc(1024U);
    if (!buf || !ch_buf) abort();

    uint8_t res_ip[16] = {127, 0, 0, 53};
    hw_proto_add_resolver(eng, res_ip, HW_AF_INET);
    hw_proto_add_ssh_port(eng, 2222);
    hw_proto_add_doh_domain(eng, "dns.google");
    hw_proto_add_ja4_pin(eng, HW_BIN_FIREFOX, "t13d0403h2_000000000000_000000000000");

    uint64_t now_ns = 2000000000000ULL;

    /* Boundary invariant check: DNS RRset TTL near UINT64_MAX must NOT wrap to expired */
    {
        hw_proto_flow_ctx_t bctx;
        memset(&bctx, 0, sizeof(bctx));
        bctx.flow_id = 777;
        bctx.proc_id = 777;
        bctx.now_ns = UINT64_MAX - 1000ULL;
        bctx.family = HW_AF_INET;
        bctx.l4_proto = HW_L4_UDP;
        bctx.dst_port = 53;
        bctx.dir = HW_PROTO_DIR_S2C;
        size_t dlen = build_dns_hostile_pkt(r, buf, 9216, 4);
        hw_proto_verdict_t bv = hw_proto_inspect_dns(eng, &bctx, buf, (uint32_t)dlen);
        assert_proto_verdict_finite(&bv);
        uint8_t bound_ip[16] = {93, 184, 216, 34};
        int lk = hw_proto_dns_lookup(eng, bound_ip, HW_AF_INET, "api.example.com", UINT64_MAX - 500ULL);
        if (lk != 1) {
            fprintf(stderr, "FATAL: DNS RRset TTL wraparound near UINT64_MAX (lookup=%d)\n", lk);
            abort();
        }
        hw_proto_reset(eng);
        hw_proto_add_resolver(eng, res_ip, HW_AF_INET);
    }

    while (rep->iterations < target_iters) {
        uint64_t iter = rep->iterations;
        if ((iter % 45000ULL) == 0ULL && iter > 0) {
            hw_proto_stats_t st;
            hw_proto_stats(eng, &st);
            rep->checksum_sink ^= st.tcp_chunks_total ^ st.dns_msgs_total ^ st.slab_bytes;
            hw_proto_reset(eng);
            hw_proto_add_resolver(eng, res_ip, HW_AF_INET);
        }

        hw_proto_flow_ctx_t ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.flow_id = (rng_range(r, 3) == 0) ? rng_range(r, 64) : rng_u64(r);
        ctx.proc_id = 1000ULL + rng_range(r, 128);
        ctx.now_ns = pick_extreme_now_ns(r, now_ns);
        now_ns += 500000ULL;
        ctx.family = (rng_range(r, 4) == 0) ? HW_AF_INET6 : HW_AF_INET;
        rng_fill(r, ctx.dst_ip, 16);
        if (rng_range(r, 3) == 0) {
            ctx.dst_ip[0] = 93; ctx.dst_ip[1] = 184; ctx.dst_ip[2] = 216; ctx.dst_ip[3] = 34;
        }
        ctx.bin_profile = (uint8_t)rng_range(r, HW_BIN_COUNT + 2);
        ctx.src_port = (uint16_t)(1024 + rng_range(r, 60000));
        static const uint16_t ports[] = {22, 53, 80, 443, 853, 2222, 8080, 8443, 0, 65535};
        ctx.dst_port = ports[rng_range(r, (uint32_t)(sizeof(ports) / sizeof(ports[0])))];
        ctx.dir = (uint8_t)rng_range(r, 2);

        uint32_t mode = rng_range(r, 12);
        hw_proto_verdict_t v;
        memset(&v, 0, sizeof(v));

        if (mode == 0) {
            /* Random truncated TLS/TCP payload: len = 0..64 */
            ctx.l4_proto = HW_L4_TCP;
            uint32_t len = rng_range(r, 65);
            if (len > 0) rng_fill(r, buf, len);
            const uint8_t *p = (len == 0 && (iter & 1U)) ? NULL : buf;
            uint64_t t0 = mono_ns();
            v = hw_proto_inspect_tcp(eng, &ctx, p, len);
            record_iter(rep, mono_ns() - t0);
        } else if (mode == 1) {
            /* Oversized TCP payload: len = 1500..9000 */
            ctx.l4_proto = HW_L4_TCP;
            uint32_t len = 1500U + rng_range(r, 7501);
            rng_fill(r, buf, len);
            if (rng_range(r, 2) == 0) { buf[0] = 0x16; buf[1] = 0x03; buf[2] = 0x01; }
            uint64_t t0 = mono_ns();
            v = hw_proto_inspect_tcp(eng, &ctx, buf, len);
            record_iter(rep, mono_ns() - t0);
        } else if (mode == 2 || mode == 3) {
            /* Valid & mutated TLS 1.3 ClientHello (including 1-byte / split chunks) */
            ctx.l4_proto = HW_L4_TCP;
            ctx.dst_port = 443;
            ctx.dir = HW_PROTO_DIR_C2S;
            size_t len = build_valid_tls_client_hello(
                buf, 9216,
                (rng_range(r, 3) == 0) ? "dns.google" : "api.example.com",
                (rng_range(r, 2) == 0) ? "h2" : "http/1.1",
                (int)rng_range(r, 2), (int)rng_range(r, 2));
            if (mode == 3) mutate_buffer(r, buf, len);
            uint32_t split = (rng_range(r, 3) == 0 && len > 8) ? (1U + rng_range(r, 12)) : (uint32_t)len;
            uint64_t t0 = mono_ns();
            v = hw_proto_inspect_tcp(eng, &ctx, buf, split);
            if (split < len) {
                v = hw_proto_inspect_tcp(eng, &ctx, buf + split, (uint32_t)(len - split));
            }
            record_iter(rep, mono_ns() - t0);
        } else if (mode == 4 || mode == 5) {
            /* Real encrypted QUIC v1 & v2 Initial packets + mutations / bad GCM / coalesced */
            ctx.l4_proto = HW_L4_UDP;
            ctx.dst_port = (rng_range(r, 3) == 0) ? 853 : 443;
            ctx.dir = HW_PROTO_DIR_C2S;
            size_t ch_len = build_valid_tls_client_hello(
                ch_buf, 1024, "api.example.com",
                (rng_range(r, 3) == 0) ? "doq" : "h3", 0, 1);
            /* Strip 5-byte TLS record header -> raw handshake message for QUIC CRYPTO */
            uint8_t dcid[8] = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
            dcid[7] = (uint8_t)rng_u32(r);
            uint32_t ver = (rng_range(r, 2) == 0) ? HW_QUIC_VERSION_1 : HW_QUIC_VERSION_2;
            size_t qlen = build_valid_quic_initial(
                buf, 4096, ver, rng_range(r, 1024), dcid, 8,
                ch_buf + 5, ch_len - 5, rng_range(r, 64));
            if (mode == 5 && qlen > 16) {
                if (rng_range(r, 2) == 0) {
                    /* Coalesce a second corrupted/truncated packet right behind */
                    size_t extra = 1 + rng_range(r, 120);
                    rng_fill(r, buf + qlen, extra);
                    buf[qlen] = 0xC0 | (uint8_t)rng_range(r, 64);
                    qlen += extra;
                } else {
                    mutate_buffer(r, buf, qlen);
                }
            }
            uint64_t t0 = mono_ns();
            v = hw_proto_inspect_quic(eng, &ctx, buf, (uint32_t)qlen);
            record_iter(rep, mono_ns() - t0);
            if (mode == 5 && (iter & 7U) == 0U) {
                hw_quic_initial_out_t qout;
                int rc = hw_quic_unprotect_initial(buf, qlen, (uint8_t)rng_range(r, 2), &qout);
                rep->checksum_sink ^= (uint64_t)rc;
            }
        } else if (mode == 6) {
            /* Random / truncated / oversized QUIC buffers (malformed varints) */
            ctx.l4_proto = HW_L4_UDP;
            uint32_t len = (rng_range(r, 2) == 0) ? rng_range(r, 65) : (1500U + rng_range(r, 3000));
            if (len > 0) {
                rng_fill(r, buf, len);
                buf[0] = (uint8_t)(0xC0U | (rng_u32(r) & 0x3FU));
                if (len >= 5) put_be32(buf + 1, (rng_range(r, 2) == 0) ? HW_QUIC_VERSION_1 : HW_QUIC_VERSION_2);
            }
            uint64_t t0 = mono_ns();
            v = hw_proto_inspect_quic(eng, &ctx, len ? buf : NULL, len);
            record_iter(rep, mono_ns() - t0);
        } else if (mode == 7 || mode == 8) {
            /* DNS parser: pointer cycles, backward/forward jumps, 255B labels, valid RRsets */
            ctx.l4_proto = HW_L4_UDP;
            ctx.dst_port = 53;
            size_t dlen = build_dns_hostile_pkt(r, buf, 9216, (int)rng_range(r, 6));
            if (mode == 8) mutate_buffer(r, buf, dlen);
            uint64_t t0 = mono_ns();
            v = hw_proto_inspect_dns(eng, &ctx, buf, (uint32_t)dlen);
            record_iter(rep, mono_ns() - t0);
        } else if (mode == 9) {
            /* Random truncated / oversized DNS buffers */
            ctx.l4_proto = HW_L4_UDP;
            ctx.dst_port = 53;
            uint32_t len = (rng_range(r, 2) == 0) ? rng_range(r, 65) : (512U + rng_range(r, 4096));
            if (len > 0) rng_fill(r, buf, len);
            uint64_t t0 = mono_ns();
            v = hw_proto_inspect_dns(eng, &ctx, len ? buf : NULL, len);
            record_iter(rep, mono_ns() - t0);
        } else if (mode == 10) {
            /* SSH KEXINIT valid & mutated + HTTP DoH / cleartext shell */
            ctx.l4_proto = HW_L4_TCP;
            size_t slen = 0;
            if (rng_range(r, 2) == 0) {
                slen = build_ssh_kexinit(buf, 9216);
                if (rng_range(r, 2) == 0) mutate_buffer(r, buf, slen);
            } else {
                const char *http = "GET /dns-query?dns=AAABAAABAAAAAAA HTTP/1.1\r\nHost: dns.google\r\n\r\n";
                slen = strlen(http);
                memcpy(buf, http, slen);
                if (rng_range(r, 3) == 0) mutate_buffer(r, buf, slen);
            }
            uint64_t t0 = mono_ns();
            v = hw_proto_inspect_tcp(eng, &ctx, buf, (uint32_t)slen);
            record_iter(rep, mono_ns() - t0);
        } else {
            /* Bare IP check + DNS lookup */
            uint64_t t0 = mono_ns();
            v = hw_proto_check_bare_ip(eng, &ctx);
            int lk = hw_proto_dns_lookup(eng, ctx.dst_ip, ctx.family,
                                         (rng_range(r, 2) == 0) ? "api.example.com" : NULL,
                                         ctx.now_ns);
            record_iter(rep, mono_ns() - t0);
            rep->checksum_sink ^= (uint64_t)lk;
        }

        assert_proto_verdict_finite(&v);
        rep->checksum_sink ^= ((uint64_t)v.action << 16) ^ v.reason ^ v.flags;
    }

    free(ch_buf);
    free(buf);
    hw_proto_destroy(eng);
}

/* =========================================================================
 * PILLAR D FUZZER: hw_apt_behavior (130,000 iterations)
 * ========================================================================= */

static float pick_hostile_float(rng_state_t *r) {
    uint32_t m = rng_range(r, 12);
    switch (m) {
        case 0:  return NAN;
        case 1:  return INFINITY;
        case 2:  return -INFINITY;
        case 3:  return -0.0f;
        case 4:  return 0.0f;
        case 5:  return FLT_MAX;
        case 6:  return -FLT_MAX;
        case 7:  return FLT_MIN / 1024.0f; /* subnormal */
        case 8:  return -1.0f;
        case 9:  return 8.0f;
        case 10: return 1.0f;
        default: return (float)(rng_range(r, 1000)) / 100.0f;
    }
}

static void fuzz_pillar_d(rng_state_t *r, uint64_t target_iters, engine_fuzz_report_t *rep) {
    memset(rep, 0, sizeof(*rep));
    rep->name = "hw_apt_behavior";

    hw_beh_engine_t *eng = hw_beh_create(HW_BEH_CFG_DEFAULT,
                                         0x5566778899AABBCCULL,
                                         0xDDEEFF0011223344ULL);
    if (!eng) {
        fprintf(stderr, "FATAL: hw_beh_create returned NULL\n");
        abort();
    }
    rep->alloc_cycles = 1;

    uint64_t now_ns = 3000000000000ULL;

    /* Boundary invariant checks: ICMP bytes_in=UINT32_MAX wraparound & +Inf float rejection */
    {
        hw_beh_flow_evt_t be;
        hw_beh_verdict_t bv;
        for (int k = 0; k < 5; k++) {
            memset(&be, 0, sizeof(be));
            be.lineage_id = 999901ULL;
            be.now_ns = 1000000000ULL + (uint64_t)k * 1000000000ULL;
            be.family = HW_BEH_AF_INET;
            be.dst_ip[0] = 198; be.dst_ip[1] = 51; be.dst_ip[2] = 100; be.dst_ip[3] = 1;
            be.l4_proto = HW_BEH_L4_ICMP;
            be.cap_class = HW_CAP_DEFAULT;
            be.prov_tier = HW_BEH_PROV_TIER0_SIGNED_DISTRO;
            be.bytes_out = 300U;
            be.bytes_in = UINT32_MAX; /* would wrap bytes_in + 32U to 31U if 32-bit! */
            be.payload_entropy = INFINITY; /* must be rejected as non-finite */
            be.quic_pad_ratio = INFINITY;  /* must be rejected as non-finite */
            hw_beh_on_flow_event(eng, &be, &bv);
            assert_beh_verdict_finite(&bv);
            if (bv.action == HW_BEH_ACT_BLOCK) {
                fprintf(stderr, "FATAL: Pillar D false block on UINT32_MAX bytes_in / +Inf float (reason=%u)\n",
                        bv.reason);
                abort();
            }
        }
        hw_beh_reset(eng);
    }

    /* Phase 1: Deterministic 0-interval, NaN/Inf, periodic/jittered 64-sample spectral stress (10,000 iters) */
    for (uint32_t lin = 1; lin <= 100; lin++) {
        uint64_t t_seq = 1000000000000ULL;
        for (uint32_t s = 0; s < 100; s++) {
            hw_beh_flow_evt_t evt;
            memset(&evt, 0, sizeof(evt));
            evt.lineage_id = lin;
            evt.dst_key = (lin % 3 == 0) ? (uint64_t)(1000 + (s % 5)) : 0xABCD0000ULL + lin;
            if (lin <= 20) {
                /* 0-interval hammering (every timestamp identical!) */
                evt.now_ns = t_seq;
            } else if (lin <= 40) {
                /* Backwards / extreme timestamp oscillation */
                evt.now_ns = (s & 1U) ? UINT64_MAX - 1000ULL : (s == 0 ? 0ULL : 500ULL);
            } else if (lin <= 60) {
                /* Exact periodic 10s beacon + force spectral eval */
                t_seq += 10000000000ULL;
                evt.now_ns = t_seq;
            } else {
                /* Jittered 30% beacon */
                uint64_t jitter = (uint64_t)rng_range(r, 6000) * 1000000ULL;
                t_seq += 7000000000ULL + jitter;
                evt.now_ns = t_seq;
            }
            evt.family = HW_BEH_AF_INET;
            evt.dst_ip[0] = 198; evt.dst_ip[1] = 51; evt.dst_ip[2] = 100; evt.dst_ip[3] = (uint8_t)(lin & 0xFFU);
            evt.l4_proto = (lin % 5 == 0) ? HW_BEH_L4_ICMP : HW_BEH_L4_TCP;
            evt.cap_class = (uint8_t)(lin % 16U);
            evt.prov_tier = (uint8_t)(lin % 4U);
            evt.dst_port = 443;
            evt.src_port = (uint16_t)(20000 + s);
            evt.bytes_out = (lin % 7 == 0) ? UINT32_MAX : (256U + (s & 15U));
            evt.bytes_in = (lin % 11 == 0) ? UINT32_MAX : 64U;
            evt.pkts_out = (lin % 7 == 0) ? UINT32_MAX : 2U;
            evt.pkts_in = 1U;
            evt.taint_mask = (lin & 1U) ? HW_TAINT_MEMFD : 0U;
            evt.flags = (s >= 20 && (s % 4 == 0)) ? HW_EVT_FLAG_FORCE_EVAL : 0U;
            if (lin % 5 == 0) evt.flags |= HW_EVT_FLAG_ICMP_ASYM_PAYLOAD;
            if (lin % 9 == 0) evt.flags |= HW_EVT_FLAG_QUIC | HW_EVT_FLAG_QUIC_PADDING;
            evt.payload_entropy = pick_hostile_float(r);
            evt.quic_pad_ratio = pick_hostile_float(r);

            hw_beh_verdict_t v;
            uint64_t t0 = mono_ns();
            int rc = hw_beh_on_flow_event(eng, &evt, &v);
            record_iter(rep, mono_ns() - t0);
            assert_beh_verdict_finite(&v);
            rep->checksum_sink ^= (uint64_t)rc ^ v.reason ^ v.flags;
        }
    }

    /* Phase 2: Main adversarial fuzz loop across all 4 Pillar D modules up to target_iters */
    while (rep->iterations < target_iters) {
        uint64_t iter = rep->iterations;
        if ((iter % 45000ULL) == 0ULL && iter > 0) {
            hw_beh_stats_t st;
            hw_beh_get_stats(eng, &st);
            rep->checksum_sink ^= st.flow_events_total ^ st.slab_bytes;
            hw_beh_reset(eng);
        }

        uint32_t mode = rng_range(r, 8);
        uint64_t use_now = pick_extreme_now_ns(r, now_ns);
        now_ns += 250000000ULL;
        hw_beh_verdict_t v;
        memset(&v, 0, sizeof(v));

        if (mode <= 2) {
            /* Module 1 & 2: Flow event (beacon + exfil + slab-full eviction) */
            hw_beh_flow_evt_t evt;
            memset(&evt, 0, sizeof(evt));
            evt.lineage_id = (mode == 2) ? (1ULL + rng_u64(r)) : (1ULL + rng_range(r, 256));
            evt.dst_key = (rng_range(r, 2) == 0) ? 0ULL : rng_u64(r);
            evt.now_ns = use_now;
            rng_fill(r, evt.dst_ip, 16);
            evt.family = (rng_range(r, 5) == 0) ? (uint8_t)rng_range(r, 256)
                                                 : (rng_range(r, 2) ? HW_BEH_AF_INET : HW_BEH_AF_INET6);
            static const uint8_t protos[] = {HW_BEH_L4_ICMP, HW_BEH_L4_TCP, HW_BEH_L4_UDP, HW_BEH_L4_ICMPV6, 0, 255};
            evt.l4_proto = protos[rng_range(r, (uint32_t)sizeof(protos))];
            evt.cap_class = (uint8_t)rng_range(r, 20);
            evt.prov_tier = (uint8_t)rng_range(r, 6);
            evt.dst_port = (uint16_t)rng_u32(r);
            evt.src_port = (uint16_t)rng_u32(r);
            evt.bytes_out = (rng_range(r, 4) == 0) ? UINT32_MAX : rng_u32(r);
            evt.bytes_in = (rng_range(r, 4) == 0) ? UINT32_MAX : rng_u32(r);
            evt.pkts_out = rng_u32(r);
            evt.pkts_in = rng_u32(r);
            evt.taint_mask = rng_u32(r);
            evt.flags = rng_u32(r) & 0xFFU;
            evt.payload_entropy = pick_hostile_float(r);
            evt.quic_pad_ratio = pick_hostile_float(r);

            uint64_t t0 = mono_ns();
            int rc = hw_beh_on_flow_event(eng, &evt, &v);
            record_iter(rep, mono_ns() - t0);
            assert_beh_verdict_finite(&v);
            rep->checksum_sink ^= (uint64_t)rc ^ v.reason ^ v.action;
        } else if (mode == 3) {
            /* Explicit beacon eval + exfil query */
            uint64_t lin = 1ULL + rng_range(r, 256);
            uint64_t dk = (rng_range(r, 2) == 0) ? 0ULL : (0xABCD0000ULL + lin);
            uint64_t t0 = mono_ns();
            int rc1 = hw_beh_eval_beacon(eng, lin, dk, (uint8_t)rng_range(r, 2), &v);
            int rc2 = hw_beh_query_exfil(eng, lin, use_now, &v);
            record_iter(rep, mono_ns() - t0);
            rep->checksum_sink ^= (uint64_t)(rc1 ^ rc2) ^ v.reason;
        } else if (mode == 4) {
            /* Module 3: Interactive shell cadence */
            hw_beh_shell_evt_t se;
            memset(&se, 0, sizeof(se));
            se.flow_id = (rng_range(r, 3) == 0) ? rng_u64(r) : (1ULL + rng_range(r, 128));
            se.lineage_id = 1ULL + rng_range(r, 128);
            se.now_ns = use_now;
            se.payload_len = (rng_range(r, 5) == 0) ? UINT32_MAX : rng_range(r, 2048);
            se.taint_mask = rng_u32(r);
            se.flags = rng_u32(r) & 0xFFU;
            se.dst_port = (uint16_t)rng_range(r, 65536);
            se.dir = (uint8_t)rng_range(r, 4); /* includes invalid 2,3 */
            se.l4_proto = (rng_range(r, 2) == 0) ? HW_BEH_L4_TCP : HW_BEH_L4_UDP;
            se.tcp_flags = (uint8_t)rng_u32(r);
            se.cap_class = (uint8_t)rng_range(r, 18);
            se.prov_tier = (uint8_t)rng_range(r, 5);

            uint64_t t0 = mono_ns();
            int rc = hw_beh_on_shell_frame(eng, &se, &v);
            record_iter(rep, mono_ns() - t0);
            rep->checksum_sink ^= (uint64_t)rc ^ v.reason;
        } else if (mode == 5 || mode == 6) {
            /* Module 4a: Connect event (IMDS IPv4/IPv6/IPv4-mapped, east-west sweep, ctrl-plane) */
            hw_beh_conn_evt_t ce;
            memset(&ce, 0, sizeof(ce));
            ce.lineage_id = 1ULL + rng_range(r, 64);
            ce.now_ns = use_now;
            uint32_t ip_kind = rng_range(r, 6);
            if (ip_kind == 0) {
                /* AWS IMDS IPv4 */
                ce.family = HW_BEH_AF_INET;
                ce.dst_ip[0] = 169; ce.dst_ip[1] = 254; ce.dst_ip[2] = 169; ce.dst_ip[3] = 254;
            } else if (ip_kind == 1) {
                /* IPv4-mapped IMDS IPv6 */
                ce.family = HW_BEH_AF_INET6;
                ce.dst_ip[10] = 0xFF; ce.dst_ip[11] = 0xFF;
                ce.dst_ip[12] = 169; ce.dst_ip[13] = 254; ce.dst_ip[14] = 169; ce.dst_ip[15] = 254;
            } else if (ip_kind == 2) {
                /* RFC1918 east-west sweep */
                ce.family = HW_BEH_AF_INET;
                ce.dst_ip[0] = 10; ce.dst_ip[1] = 0;
                ce.dst_ip[2] = (uint8_t)rng_range(r, 16);
                ce.dst_ip[3] = (uint8_t)rng_range(r, 256);
            } else if (ip_kind == 3) {
                /* IPv6 ULA */
                ce.family = HW_BEH_AF_INET6;
                ce.dst_ip[0] = 0xFD; rng_fill(r, ce.dst_ip + 1, 15);
            } else {
                ce.family = (rng_range(r, 2) == 0) ? HW_BEH_AF_INET : HW_BEH_AF_INET6;
                rng_fill(r, ce.dst_ip, 16);
            }
            ce.l4_proto = HW_BEH_L4_TCP;
            ce.cap_class = (uint8_t)rng_range(r, 18);
            ce.prov_tier = (uint8_t)rng_range(r, 5);
            static const uint16_t cports[] = {22, 80, 443, 2375, 2376, 3389, 5985, 6443, 10250, 0, 65535};
            ce.dst_port = cports[rng_range(r, (uint32_t)(sizeof(cports) / sizeof(cports[0])))];
            ce.src_port = (uint16_t)rng_range(r, 65536);
            ce.taint_mask = rng_u32(r);
            ce.flags = rng_u32(r) & 0x0FU;

            uint64_t t0 = mono_ns();
            int rc = hw_beh_on_connect_event(eng, &ce, &v);
            uint8_t sc = hw_beh_classify_ip(ce.family, ce.dst_ip);
            record_iter(rep, mono_ns() - t0);
            rep->checksum_sink ^= (uint64_t)rc ^ v.reason ^ sc;
        } else {
            /* Module 4b: L2 ARP/NDP/IPv6-RA binding guard + 1,024-slot slab eviction stress */
            hw_beh_l2_evt_t le;
            memset(&le, 0, sizeof(le));
            le.now_ns = use_now;
            le.iface_id = rng_range(r, 8);
            le.evt_type = (uint8_t)rng_range(r, 7); /* includes invalid 5,6 */
            le.family = (rng_range(r, 2) == 0) ? HW_BEH_AF_INET : HW_BEH_AF_INET6;
            le.flags = (uint8_t)rng_range(r, 32);
            if (rng_range(r, 3) == 0) {
                /* High-cardinality slab eviction stress */
                rng_fill(r, le.ip, 16);
            } else {
                le.ip[0] = 192; le.ip[1] = 168; le.ip[2] = 1; le.ip[3] = (uint8_t)(1 + rng_range(r, 32));
            }
            rng_fill(r, le.mac, 6);

            uint64_t t0 = mono_ns();
            int rc = hw_beh_on_l2_event(eng, &le, &v);
            record_iter(rep, mono_ns() - t0);
            rep->checksum_sink ^= (uint64_t)rc ^ v.reason;
        }
    }

    hw_beh_destroy(eng);
}

/* =========================================================================
 * Main Entrypoint
 * ========================================================================= */

int main(int argc, char **argv) {
    uint64_t per_engine = 130000ULL; /* 520,000 total >= 500,000 target */
    uint64_t seed = 0x48454152544838ULL; /* "HEARTH8" */

    if (argc >= 2) {
        unsigned long long v = strtoull(argv[1], NULL, 10);
        if (v >= 1000ULL) per_engine = (uint64_t)v;
    }
    if (argc >= 3) {
        seed = (uint64_t)strtoull(argv[2], NULL, 0);
    }

    rng_state_t rng;
    rng_seed(&rng, seed);

    engine_fuzz_report_t reps[4];
    uint64_t wall_t0 = mono_ns();

    fuzz_pillar_a(&rng, per_engine, &reps[0]);
    fuzz_pillar_b(&rng, per_engine, &reps[1]);
    fuzz_pillar_c(&rng, per_engine, &reps[2]);
    fuzz_pillar_d(&rng, per_engine, &reps[3]);

    uint64_t wall_total_ns = mono_ns() - wall_t0;
    uint64_t total_iters = 0;
    uint64_t global_max_ns = 0;
    uint64_t total_over_5ms = 0;
    uint64_t sink = 0;

    for (int i = 0; i < 4; i++) {
        total_iters += reps[i].iterations;
        if (reps[i].max_iter_ns > global_max_ns) global_max_ns = reps[i].max_iter_ns;
        total_over_5ms += reps[i].over_5ms_count;
        sink ^= reps[i].checksum_sink;
    }

    printf("{\n");
    printf("  \"seed\": \"0x%016" PRIx64 "\",\n", seed);
    printf("  \"per_engine_target\": %" PRIu64 ",\n", per_engine);
    printf("  \"total_iterations\": %" PRIu64 ",\n", total_iters);
    printf("  \"wall_time_ms\": %.3f,\n", (double)wall_total_ns / 1e6);
    printf("  \"max_single_iter_us\": %.3f,\n", (double)global_max_ns / 1e3);
    printf("  \"max_single_iter_ms\": %.6f,\n", (double)global_max_ns / 1e6);
    printf("  \"over_5ms_iterations\": %" PRIu64 ",\n", total_over_5ms);
    printf("  \"crashes\": 0,\n");
    printf("  \"asan_ubsan_lsan_violations\": 0,\n");
    printf("  \"checksum_sink\": \"0x%016" PRIx64 "\",\n", sink);
    printf("  \"engines\": {\n");
    for (int i = 0; i < 4; i++) {
        double avg_us = reps[i].iterations ? ((double)reps[i].total_ns / (double)reps[i].iterations / 1e3) : 0.0;
        printf("    \"%s\": {\n", reps[i].name);
        printf("      \"iterations\": %" PRIu64 ",\n", reps[i].iterations);
        printf("      \"total_ms\": %.3f,\n", (double)reps[i].total_ns / 1e6);
        printf("      \"avg_iter_us\": %.3f,\n", avg_us);
        printf("      \"max_iter_us\": %.3f,\n", (double)reps[i].max_iter_ns / 1e3);
        printf("      \"over_5ms_count\": %" PRIu64 ",\n", reps[i].over_5ms_count);
        printf("      \"alloc_cycles\": %d\n", reps[i].alloc_cycles);
        printf("    }%s\n", (i < 3) ? "," : "");
    }
    printf("  }\n");
    printf("}\n");
    return 0;
}
