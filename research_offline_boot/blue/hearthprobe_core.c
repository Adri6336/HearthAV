/*
 * hearthprobe_core.c — Native C11 Deep File Investigation Core for HearthProbe
 *
 * HearthAV Research Branch 2 — Pillar D (Deep File Engine Beyond ClamAV)
 *
 * Implements:
 *   1. Tier 1 Info-Theoretic Profiler (`hp_analyze_entropy`):
 *      - Global Shannon entropy
 *      - Sliding-window (1 KiB window, 512 B stride) max/mean/variance/min/p95/cliff
 *      - Pearson chi^2 byte-uniformity statistic & Wilson-Hilferty Z-score
 *      - First-order Markov byte-bigram conditional entropy, mutual information,
 *        and KL divergence (exact 256x256 uniform + 8-class ASCII & x86-64 models)
 *      - Printable-ASCII ratio, null ratio, IoC(1), diff-1 IoC
 *
 *   2. Tier 2 Native x86-64 Syscall & Backward Abstract Dataflow Engine
 *      (`hp_extract_x86_64_syscalls`):
 *      - Bounds-checked 15-byte x86-64 instruction decoder (legacy prefixes, REX,
 *        VEX2/VEX3/EVEX, 1-byte / 0F 2-byte / 0F38 / 0F3A opcodes, ModRM/SIB/disp/imm)
 *      - Backward multi-offset instruction boundary resynchronization & chain scoring
 *      - Bounded backward abstract dataflow & constant folding over RAX..R15 + 16-slot stack:
 *        mov imm/reg, xor/sub zeroing, add/sub/xor/or/and imm & reg, inc/dec/neg/not,
 *        shl/shr/sar, imul, lea [base + idx*scale + disp], xchg, push imm / pop reg,
 *        32-bit zero-extension semantics
 *      - 1-hop syscall wrapper resolution (SysV C/Rust/musl RDI/RSI/RDX, Go RegABI RAX,
 *        Go stack ABI [rsp+off]) via single-pass `call rel32` (E8) callsite scanning
 *      - Deduplicated resolved Linux x86-64 & int 0x80 syscall table + confidence flags
 *
 *   3. Tier 3A Fast Native Cryptanalysis (`hp_xor_cryptanalyze`, `hp_crypt_decrypt`):
 *      - Single-byte XOR sweep (1..255) via O(256) histogram scoring + magic cribs
 *      - Multi-byte repeating XOR (keylen 2..64) via Normalized Index of Coincidence (IoC),
 *        fundamental period disambiguation, per-column ASCII-code & ELF-null-mode/crib recovery
 *      - Rolling / CBC-XOR (`p[i] = c[i] ^ c[i-1] ^ k`), linear rolling XOR
 *        (`p[i] = c[i] ^ ((k0 + i*step) & 0xff)`), Additive/Caesar `(c[i] - k) & 0xff`,
 *        Bitwise Rotate `ror8(c[i], r)`, Bitwise NOT, and combined Add+Rotate sweep
 *
 * Security & Build Guarantees:
 *   - Strict C11, zero undefined behavior, zero -lm dependency, zero global mutable state
 *     beyond idempotent read-only LUT initialization
 *   - Compiles cleanly with:
 *       gcc -O2 -Wall -Wextra -Werror -shared -fPIC hearthprobe_core.c -o libhearthprobe.so
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <stdio.h>

/* =========================================================================
 * Self-Contained IEEE-754 Math Primitives (Zero -lm Dependency)
 * ========================================================================= */

static double hp_log2_pos(double x) {
    if (x <= 0.0) {
        return 0.0;
    }
    uint64_t bits = 0;
    memcpy(&bits, &x, sizeof(bits));

    int64_t exp_val = (int64_t)((bits >> 52) & 0x7FFu) - 1023;
    uint64_t mant_bits = (bits & 0x000FFFFFFFFFFFFFULL) | 0x3FF0000000000000ULL;
    double m = 1.0;
    memcpy(&m, &mant_bits, sizeof(m));

    static const double SQRT2 = 1.41421356237309504880;
    if (m > SQRT2) {
        m *= 0.5;
        exp_val += 1;
    }

    double y = (m - 1.0) / (m + 1.0);
    double y2 = y * y;
    double term = y;
    double sum = term;

    term *= y2; sum += term * (1.0 / 3.0);
    term *= y2; sum += term * (1.0 / 5.0);
    term *= y2; sum += term * (1.0 / 7.0);
    term *= y2; sum += term * (1.0 / 9.0);
    term *= y2; sum += term * (1.0 / 11.0);
    term *= y2; sum += term * (1.0 / 13.0);
    term *= y2; sum += term * (1.0 / 15.0);

    static const double INV_LN2 = 1.44269504088896340736;
    return (double)exp_val + (2.0 * sum * INV_LN2);
}

static double hp_ln_pos(double x) {
    static const double LN2 = 0.69314718055994530942;
    return hp_log2_pos(x) * LN2;
}

static inline uint32_t read_u32_le(const uint8_t *p) {
    uint32_t v = 0;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline uint64_t read_u64_le(const uint8_t *p) {
    uint64_t v = 0;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline int32_t read_i32_le(const uint8_t *p) {
    int32_t v = 0;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline uint16_t read_u16_le(const uint8_t *p) {
    uint16_t v = 0;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline uint8_t ror8(uint8_t v, unsigned int r) {
    r &= 7u;
    if (r == 0u) return v;
    return (uint8_t)((v >> r) | (uint8_t)(v << (8u - r)));
}

/* =========================================================================
 * TIER 1: Info-Theoretic Profiler (`hp_analyze_entropy`)
 * ========================================================================= */

#define HP_WIN_SIZE   1024u
#define HP_WIN_STRIDE 512u

typedef struct {
    double   h_global;
    double   h_win_max;
    double   h_win_mean;
    double   h_win_var;
    double   h_win_min;
    double   h_win_p95;
    double   h_cliff_max;
    uint64_t h_cliff_off;
    double   frac_hi_ent;
    double   chi2_stat;
    double   chi2_zscore;
    double   markov_cond_h;
    double   markov_mutual_info;
    double   markov_kl_uniform;
    double   markov_kl_ascii;
    double   markov_kl_x86;
    double   printable_ratio;
    double   null_ratio;
    double   ioc_order1;
    double   ioc_diff1;
    uint64_t total_windows;
    uint64_t total_bytes;
} HpEntropyResult;

static double g_nlog2n_1024[HP_WIN_SIZE + 1];
static volatile int g_lut_ready = 0;

static void init_entropy_lut(void) {
    if (g_lut_ready) {
        return;
    }
    g_nlog2n_1024[0] = 0.0;
    for (uint32_t i = 1; i <= HP_WIN_SIZE; i++) {
        g_nlog2n_1024[i] = (double)i * hp_log2_pos((double)i);
    }
    g_lut_ready = 1;
}

static inline double window_entropy_1024(const uint32_t hist[256]) {
    double sum = 0.0;
    for (int i = 0; i < 256; i++) {
        uint32_t c = hist[i];
        if (c > 0u) {
            sum += g_nlog2n_1024[c];
        }
    }
    double h = 10.0 - (sum * (1.0 / 1024.0));
    if (h < 0.0) h = 0.0;
    if (h > 8.0) h = 8.0;
    return h;
}

/* 8 coarse byte classes for compact Markov KL comparison:
 * 0: NUL (0x00)
 * 1: Whitespace (\t \n \r ' ')
 * 2: ASCII Alpha (A-Z, a-z)
 * 3: ASCII Digit (0-9)
 * 4: ASCII Punctuation
 * 5: Common x86-64 prefix/opcode bytes (REX 40..4f, 0f, 89, 8b, e8, 55, c3, ff, 48)
 * 6: Other control bytes (0x01..0x1f, 0x7f)
 * 7: High bytes (0x80..0xff)
 */
static inline int byte_to_class8(uint8_t b) {
    if (b == 0x00u) return 0;
    if (b == ' ' || b == '\n' || b == '\r' || b == '\t') return 1;
    if ((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')) {
        if (b >= 0x40u && b <= 0x4Fu) return 5; /* overlap with REX handled in ref model */
        return 2;
    }
    if (b >= '0' && b <= '9') return 3;
    if (b >= 0x21u && b <= 0x7Eu) return 4;
    if (b == 0x0Fu || b == 0x89u || b == 0x8Bu || b == 0xE8u || b == 0xC3u || b == 0xFFu) return 5;
    if (b < 0x20u || b == 0x7Fu) return 6;
    return 7;
}

static inline int is_printable_ascii(uint8_t b) {
    return (b >= 0x20u && b <= 0x7Eu) || b == '\t' || b == '\n' || b == '\r';
}

/* Reference 8x8 class transition probabilities (Laplace-smoothed) for ASCII scripts & x86-64 code */
static double compute_class8_kl(const uint64_t trans[8][8], uint64_t total, int model_type) {
    if (total == 0u) return 0.0;
    /* Marginal class weights approximating typical ASCII/script vs x86-64 code */
    static const double ascii_w[8] = {0.002, 0.160, 0.500, 0.055, 0.195, 0.080, 0.004, 0.004};
    static const double x86_w[8]   = {0.220, 0.030, 0.060, 0.025, 0.065, 0.180, 0.080, 0.340};
    const double *w = (model_type == 0) ? ascii_w : x86_w;

    double kl = 0.0;
    const double eps = 1e-6;
    double inv_tot = 1.0 / (double)total;
    for (int i = 0; i < 8; i++) {
        for (int j = 0; j < 8; j++) {
            double p = (double)trans[i][j] * inv_tot;
            if (p <= 0.0) continue;
            /* Reference transition q(i,j): boost self-transitions for NUL/alpha/high */
            double q = w[i] * w[j];
            if (model_type == 0 && i == 2 && j == 2) q *= 1.4;
            if (model_type == 1 && i == 0 && j == 0) q *= 2.0;
            if (model_type == 1 && i == 5 && (j == 7 || j == 5)) q *= 1.5;
            kl += p * hp_ln_pos((p + eps) / (q + eps));
        }
    }
    return kl < 0.0 ? 0.0 : kl;
}

int hp_analyze_entropy(const uint8_t *buf, size_t len, HpEntropyResult *out) {
    if (out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (buf == NULL || len == 0u) {
        return 0;
    }

    init_entropy_lut();
    out->total_bytes = (uint64_t)len;

    uint64_t hist[256];
    memset(hist, 0, sizeof(hist));

    uint64_t printable_cnt = 0;
    for (size_t i = 0; i < len; i++) {
        uint8_t b = buf[i];
        hist[b]++;
        if (is_printable_ascii(b)) {
            printable_cnt++;
        }
    }

    out->printable_ratio = (double)printable_cnt / (double)len;
    out->null_ratio = (double)hist[0] / (double)len;

    /* Global Shannon entropy & Pearson chi^2 & Order-1 IoC */
    double h_glob = 0.0;
    double expected = (double)len / 256.0;
    double chi2 = 0.0;
    double ioc_num = 0.0;
    double inv_len = 1.0 / (double)len;

    for (int i = 0; i < 256; i++) {
        uint64_t c = hist[i];
        if (c > 0u) {
            double p = (double)c * inv_len;
            h_glob -= p * hp_log2_pos(p);
            if (c > 1u) {
                ioc_num += (double)c * (double)(c - 1u);
            }
        }
        double diff = (double)c - expected;
        chi2 += (diff * diff) / expected;
    }
    if (h_glob < 0.0) h_glob = 0.0;
    if (h_glob > 8.0) h_glob = 8.0;
    out->h_global = h_glob;
    out->chi2_stat = chi2;
    /* sqrt(510) = 22.58317958127243 */
    out->chi2_zscore = (chi2 - 255.0) / 22.58317958127243;
    if (len > 1u) {
        out->ioc_order1 = ioc_num / ((double)len * (double)(len - 1u));
    }

    /* Diff-1 IoC (on up to 64 KiB sample for rolling-XOR detection) */
    if (len >= 32u) {
        size_t dlen = len < 65536u ? len : 65536u;
        uint32_t dhist[256];
        memset(dhist, 0, sizeof(dhist));
        for (size_t i = 1; i < dlen; i++) {
            dhist[(uint8_t)(buf[i] ^ buf[i - 1])]++;
        }
        double dn = (double)(dlen - 1u);
        double dioc = 0.0;
        for (int i = 0; i < 256; i++) {
            if (dhist[i] > 1u) {
                dioc += (double)dhist[i] * (double)(dhist[i] - 1u);
            }
        }
        out->ioc_diff1 = dioc / (dn * (dn - 1.0));
    }

    /* Sliding-window Shannon entropy: 1 KiB window, 512 B stride */
    if (len < HP_WIN_SIZE) {
        out->h_win_max = h_glob;
        out->h_win_mean = h_glob;
        out->h_win_min = h_glob;
        out->h_win_p95 = h_glob;
        out->h_win_var = 0.0;
        out->h_cliff_max = 0.0;
        out->h_cliff_off = 0;
        out->frac_hi_ent = (h_glob > 7.2) ? 1.0 : 0.0;
        out->total_windows = 1u;
    } else {
        uint32_t wh[256];
        memset(wh, 0, sizeof(wh));
        for (size_t i = 0; i < HP_WIN_SIZE; i++) {
            wh[buf[i]]++;
        }

        uint64_t qhist[256];
        memset(qhist, 0, sizeof(qhist));

        double h_max = -1.0;
        double h_min = 9.0;
        double prev_h = 0.0;
        double max_cliff = 0.0;
        uint64_t cliff_off = 0;
        uint64_t hi_cnt = 0;
        uint64_t win_cnt = 0;

        /* Welford's online mean & M2 for variance */
        double mean = 0.0;
        double m2 = 0.0;

        for (size_t pos = 0; pos + HP_WIN_SIZE <= len; pos += HP_WIN_STRIDE) {
            if (pos > 0u) {
                for (size_t j = 0; j < HP_WIN_STRIDE; j++) {
                    wh[buf[pos - HP_WIN_STRIDE + j]]--;
                    wh[buf[pos + HP_WIN_SIZE - HP_WIN_STRIDE + j]]++;
                }
            }
            double h = window_entropy_1024(wh);
            if (h > h_max) h_max = h;
            if (h < h_min) h_min = h;
            if (h > 7.2) hi_cnt++;

            if (win_cnt > 0u) {
                double diff = h - prev_h;
                if (diff < 0.0) diff = -diff;
                if (diff > max_cliff) {
                    max_cliff = diff;
                    cliff_off = (uint64_t)pos;
                }
            }
            prev_h = h;
            win_cnt++;

            double delta = h - mean;
            mean += delta / (double)win_cnt;
            double delta2 = h - mean;
            m2 += delta * delta2;

            int qbin = (int)(h * 31.875); /* maps [0,8] -> [0,255] */
            if (qbin < 0) qbin = 0;
            if (qbin > 255) qbin = 255;
            qhist[qbin]++;
        }

        out->h_win_max = h_max;
        out->h_win_min = h_min;
        out->h_win_mean = mean;
        out->h_win_var = (win_cnt > 1u) ? (m2 / (double)win_cnt) : 0.0;
        out->h_cliff_max = max_cliff;
        out->h_cliff_off = cliff_off;
        out->frac_hi_ent = (win_cnt > 0u) ? ((double)hi_cnt / (double)win_cnt) : 0.0;
        out->total_windows = win_cnt;

        /* Compute p95 from quantized histogram */
        uint64_t target = (uint64_t)((double)win_cnt * 0.95);
        if (target == 0u) target = 1u;
        uint64_t acc = 0;
        double p95 = h_max;
        for (int b = 0; b < 256; b++) {
            acc += qhist[b];
            if (acc >= target) {
                p95 = ((double)b + 0.5) / 31.875;
                if (p95 > h_max) p95 = h_max;
                break;
            }
        }
        out->h_win_p95 = p95;
    }

    /* First-order Markov byte-bigram transition entropy, mutual information & KL divergence.
     * Uses unbiased 16x16 nibble-quantized transition matrix (256 cells, zero heap alloc)
     * plus 8x8 semantic class KL models so statistics remain accurate even on 1-16 KiB blobs. */
    if (len >= 2u) {
        size_t blen = len <= (2u * 1024u * 1024u) ? len : (2u * 1024u * 1024u);
        uint64_t trans16[16][16];
        uint64_t row16[16];
        uint64_t col16[16];
        uint64_t class_trans[8][8];
        memset(trans16, 0, sizeof(trans16));
        memset(row16, 0, sizeof(row16));
        memset(col16, 0, sizeof(col16));
        memset(class_trans, 0, sizeof(class_trans));

        uint8_t prev = buf[0];
        int prev_q = (int)(prev >> 4);
        int prev_c = byte_to_class8(prev);
        for (size_t i = 1; i < blen; i++) {
            uint8_t cur = buf[i];
            int cur_q = (int)(cur >> 4);
            int cur_c = byte_to_class8(cur);
            trans16[prev_q][cur_q]++;
            row16[prev_q]++;
            col16[cur_q]++;
            class_trans[prev_c][cur_c]++;
            prev = cur;
            prev_q = cur_q;
            prev_c = cur_c;
        }

        uint64_t total_pairs = (uint64_t)(blen - 1u);
        double inv_pairs = 1.0 / (double)total_pairs;
        double sum_row = 0.0;
        double sum_col = 0.0;
        double sum_joint = 0.0;

        for (int r = 0; r < 16; r++) {
            if (row16[r] > 0u) sum_row += (double)row16[r] * hp_log2_pos((double)row16[r]);
            if (col16[r] > 0u) sum_col += (double)col16[r] * hp_log2_pos((double)col16[r]);
            for (int c = 0; c < 16; c++) {
                uint64_t v = trans16[r][c];
                if (v > 0u) {
                    sum_joint += (double)v * hp_log2_pos((double)v);
                }
            }
        }

        double log2_n = hp_log2_pos((double)total_pairs);
        double h_col16 = log2_n - (sum_col * inv_pairs);
        double cond_h16 = (sum_row - sum_joint) * inv_pairs;
        double mi16 = h_col16 - cond_h16;
        if (mi16 < 0.0) mi16 = 0.0;

        double joint_h16 = log2_n - (sum_joint * inv_pairs);
        if (joint_h16 < 0.0) joint_h16 = 0.0;
        if (joint_h16 > 8.0) joint_h16 = 8.0;

        /* Exact KL(P_trans16 || Uniform(256)) in nats: ln(256) - ln(2)*H_joint16 */
        static const double LN2 = 0.69314718055994530942;
        double kl_unif = (8.0 - joint_h16) * LN2;
        if (kl_unif < 0.0) kl_unif = 0.0;

        double cond_h = h_glob - mi16;
        if (cond_h < 0.0) cond_h = 0.0;
        out->markov_cond_h = cond_h;
        out->markov_mutual_info = mi16;
        out->markov_kl_uniform = kl_unif;
        out->markov_kl_ascii = compute_class8_kl(class_trans, total_pairs, 0);
        out->markov_kl_x86 = compute_class8_kl(class_trans, total_pairs, 1);
    }

    return 0;
}

/* =========================================================================
 * TIER 2: x86-64 Decoder, Backward Abstract Dataflow & 1-Hop Wrapper Engine
 * ========================================================================= */

#define HP_SC_FLAG_DIRECT       (1u << 0)
#define HP_SC_FLAG_FOLDED       (1u << 1)
#define HP_SC_FLAG_WRAPPER_1HOP (1u << 2)
#define HP_SC_FLAG_INT80        (1u << 3)
#define HP_SC_FLAG_ARG_RDI      (1u << 4)
#define HP_SC_FLAG_ARG_RDX      (1u << 5)
#define HP_SC_FLAG_ARG_R8       (1u << 6)

typedef struct {
    int32_t  nr;
    uint32_t flags;
    uint64_t site_vaddr;
    uint64_t wrapper_vaddr;
    uint64_t arg_rdi;
    uint64_t arg_rdx;
    uint64_t arg_r8;
    uint32_t hit_count;
} HpSyscallEntry;

#define HP_MAX_SYSCALL_ENTRIES 256u

typedef struct {
    uint32_t       total_syscall_sites;
    uint32_t       total_int80_sites;
    uint32_t       resolved_direct_sites;
    uint32_t       resolved_folded_sites;
    uint32_t       resolved_wrapper_callsites;
    uint32_t       unresolved_sites;
    uint32_t       wrappers_detected;
    uint32_t       entry_count;
    HpSyscallEntry entries[HP_MAX_SYSCALL_ENTRIES];
} HpSyscallSummary;

/* Decoded x86-64 instruction representation */
typedef struct {
    uint8_t  len;
    uint8_t  op_map;      /* 0: 1-byte, 1: 0F, 2: 0F38, 3: 0F3A, 4: VEX/EVEX */
    uint8_t  op;
    uint8_t  rex;         /* 0 if absent */
    uint8_t  has_66;
    uint8_t  has_67;
    uint8_t  rep_prefix;  /* 0, 0xF2, 0xF3 */
    uint8_t  has_modrm;
    uint8_t  modrm;
    uint8_t  has_sib;
    uint8_t  sib;
    uint8_t  disp_size;
    uint8_t  imm_size;
    uint8_t  is_priv_or_bad;
    uint8_t  is_terminator; /* ret, jmp, int3, hlt, ud2 */
    int64_t  disp;
    uint64_t imm;
} X86Insn;

static int decode_x86_64(const uint8_t *buf, size_t max_len, X86Insn *ins) {
    memset(ins, 0, sizeof(*ins));
    if (max_len == 0u) return 0;

    size_t limit = max_len < 15u ? max_len : 15u;
    size_t pos = 0;

    /* 1. Legacy prefixes */
    while (pos < limit) {
        uint8_t b = buf[pos];
        if (b == 0xF0u || b == 0x26u || b == 0x2Eu || b == 0x36u ||
            b == 0x3Eu || b == 0x64u || b == 0x65u) {
            pos++;
        } else if (b == 0xF2u || b == 0xF3u) {
            ins->rep_prefix = b;
            pos++;
        } else if (b == 0x66u) {
            ins->has_66 = 1;
            pos++;
        } else if (b == 0x67u) {
            ins->has_67 = 1;
            pos++;
        } else {
            break;
        }
    }
    if (pos >= limit) return 0;

    /* 2. Optional REX prefix (0x40..0x4F) */
    if ((buf[pos] & 0xF0u) == 0x40u) {
        ins->rex = buf[pos];
        pos++;
        if (pos >= limit) return 0;
    }

    uint8_t rex_w = (uint8_t)((ins->rex >> 3) & 1u);
    uint8_t b = buf[pos++];
    int need_modrm = 0;
    int imm_bytes = 0;

    /* VEX / EVEX handling (only valid when no REX prefix) */
    if (ins->rex == 0u && (b == 0xC5u || b == 0xC4u || b == 0x62u)) {
        size_t vex_extra = (b == 0xC5u) ? 1u : ((b == 0xC4u) ? 2u : 3u);
        if (pos + vex_extra >= limit) return 0;
        uint8_t mmmmm = 1u;
        if (b == 0xC4u) {
            mmmmm = (uint8_t)(buf[pos] & 0x1Fu);
            if (mmmmm < 1u || mmmmm > 3u) return 0;
        } else if (b == 0x62u) {
            mmmmm = (uint8_t)(buf[pos] & 0x03u);
            if (mmmmm < 1u || mmmmm > 3u) return 0;
        }
        pos += vex_extra;
        ins->op_map = 4;
        ins->op = buf[pos++];
        if (ins->op == 0x77u && b == 0xC5u) {
            /* vzeroupper / vzeroall */
            ins->len = (uint8_t)pos;
            return (int)pos;
        }
        need_modrm = 1;
        if (mmmmm == 3u) {
            imm_bytes = 1;
        } else if (mmmmm == 1u && (ins->op == 0x70u || ins->op == 0x71u ||
                                   ins->op == 0x72u || ins->op == 0x73u ||
                                   ins->op == 0xC2u || ins->op == 0xC4u ||
                                   ins->op == 0xC5u || ins->op == 0xC6u)) {
            imm_bytes = 1;
        }
        goto parse_modrm;
    }

    if (b == 0x0Fu) {
        if (pos >= limit) return 0;
        uint8_t op2 = buf[pos++];
        if (op2 == 0x38u) {
            if (pos >= limit) return 0;
            ins->op_map = 2;
            ins->op = buf[pos++];
            need_modrm = 1;
        } else if (op2 == 0x3Au) {
            if (pos >= limit) return 0;
            ins->op_map = 3;
            ins->op = buf[pos++];
            need_modrm = 1;
            imm_bytes = 1;
        } else {
            ins->op_map = 1;
            ins->op = op2;
            switch (op2) {
                case 0x05u: /* syscall */
                case 0x07u: /* sysret */
                case 0x08u: /* invd */
                case 0x09u: /* wbinvd */
                case 0x31u: /* rdtsc */
                case 0x77u: /* emms */
                case 0xA0u: case 0xA1u: case 0xA2u:
                case 0xA8u: case 0xA9u: case 0xAAu:
                    break;
                case 0x0Bu: /* ud2 */
                    ins->is_priv_or_bad = 1;
                    ins->is_terminator = 1;
                    break;
                case 0x80u: case 0x81u: case 0x82u: case 0x83u:
                case 0x84u: case 0x85u: case 0x86u: case 0x87u:
                case 0x88u: case 0x89u: case 0x8Au: case 0x8Bu:
                case 0x8Cu: case 0x8Du: case 0x8Eu: case 0x8Fu:
                    imm_bytes = 4;
                    break;
                case 0xC8u: case 0xC9u: case 0xCAu: case 0xCBu:
                case 0xCCu: case 0xCDu: case 0xCEu: case 0xCFu:
                    /* bswap r32/r64 */
                    break;
                case 0x70u: case 0x71u: case 0x72u: case 0x73u:
                case 0xA4u: case 0xACu: case 0xBAu: case 0xC2u:
                case 0xC4u: case 0xC5u: case 0xC6u:
                    need_modrm = 1;
                    imm_bytes = 1;
                    break;
                default:
                    if (op2 == 0x04u || op2 == 0x0Au || op2 == 0x0Cu ||
                        op2 == 0x0Eu || op2 == 0x0Fu || (op2 >= 0x24u && op2 <= 0x27u) ||
                        (op2 >= 0x36u && op2 <= 0x3Fu)) {
                        return 0; /* invalid 0F opcode */
                    }
                    need_modrm = 1;
                    break;
            }
        }
    } else {
        ins->op_map = 0;
        ins->op = b;
        /* Invalid 1-byte opcodes in 64-bit mode */
        switch (b) {
            case 0x06u: case 0x07u: case 0x0Eu:
            case 0x16u: case 0x17u: case 0x1Eu: case 0x1Fu:
            case 0x27u: case 0x2Fu: case 0x37u: case 0x3Fu:
            case 0x60u: case 0x61u: case 0x62u: case 0x82u:
            case 0x9Au: case 0xC4u: case 0xC5u: case 0xCEu:
            case 0xD4u: case 0xD5u: case 0xD6u: case 0xEAu:
                return 0;
            default:
                break;
        }

        if ((b & 0xC4u) == 0x00u && (b & 0x07u) < 4u) {
            /* 00..03, 08..0b, 10..13, 18..1b, 20..23, 28..2b, 30..33, 38..3b */
            need_modrm = 1;
        } else if ((b & 0xC7u) == 0x04u) {
            /* 04, 0c, 14, 1c, 24, 2c, 34, 3c */
            imm_bytes = 1;
        } else if ((b & 0xC7u) == 0x05u) {
            /* 05, 0d, 15, 1d, 25, 2d, 35, 3d */
            imm_bytes = (ins->has_66 && !rex_w) ? 2 : 4;
        } else if (b >= 0x50u && b <= 0x5Fu) {
            /* push/pop reg */
        } else if (b == 0x63u) {
            need_modrm = 1; /* movsxd */
        } else if (b == 0x68u) {
            imm_bytes = (ins->has_66 && !rex_w) ? 2 : 4; /* push imm32/16 */
        } else if (b == 0x69u) {
            need_modrm = 1;
            imm_bytes = (ins->has_66 && !rex_w) ? 2 : 4; /* imul */
        } else if (b == 0x6Au) {
            imm_bytes = 1; /* push imm8 */
        } else if (b == 0x6Bu) {
            need_modrm = 1;
            imm_bytes = 1; /* imul imm8 */
        } else if (b >= 0x6Cu && b <= 0x6Fu) {
            ins->is_priv_or_bad = 1; /* ins/outs */
        } else if (b >= 0x70u && b <= 0x7Fu) {
            imm_bytes = 1; /* jcc rel8 */
        } else if (b == 0x80u || b == 0x83u) {
            need_modrm = 1;
            imm_bytes = 1;
        } else if (b == 0x81u) {
            need_modrm = 1;
            imm_bytes = (ins->has_66 && !rex_w) ? 2 : 4;
        } else if (b >= 0x84u && b <= 0x8Fu) {
            need_modrm = 1;
        } else if (b >= 0x90u && b <= 0x9Fu) {
            /* nop, xchg, cbw/cwde/cdqe, cwd/cdq/cqo, pushf/popf, sahf/lahf */
        } else if (b >= 0xA0u && b <= 0xA3u) {
            imm_bytes = ins->has_67 ? 4 : 8; /* mov moffs */
        } else if (b == 0xA8u) {
            imm_bytes = 1;
        } else if (b == 0xA9u) {
            imm_bytes = (ins->has_66 && !rex_w) ? 2 : 4;
        } else if (b >= 0xB0u && b <= 0xB7u) {
            imm_bytes = 1; /* mov r8, imm8 */
        } else if (b >= 0xB8u && b <= 0xBFu) {
            imm_bytes = rex_w ? 8 : (ins->has_66 ? 2 : 4); /* mov r, imm */
        } else if (b == 0xC0u || b == 0xC1u || b == 0xC6u) {
            need_modrm = 1;
            imm_bytes = 1;
        } else if (b == 0xC7u) {
            need_modrm = 1;
            imm_bytes = (ins->has_66 && !rex_w) ? 2 : 4;
        } else if (b == 0xC2u || b == 0xCAu) {
            imm_bytes = 2;
            ins->is_terminator = 1;
        } else if (b == 0xC3u || b == 0xCBu || b == 0xCCu || b == 0xCFu) {
            ins->is_terminator = 1;
        } else if (b == 0xC8u) {
            imm_bytes = 3; /* enter */
        } else if (b == 0xCDu) {
            imm_bytes = 1; /* int imm8 */
        } else if (b >= 0xD0u && b <= 0xD3u) {
            need_modrm = 1;
        } else if (b >= 0xD8u && b <= 0xDFu) {
            need_modrm = 1;
            ins->is_priv_or_bad = 1; /* x87 unlikely right before syscall */
        } else if (b >= 0xE0u && b <= 0xE3u) {
            imm_bytes = 1;
        } else if (b >= 0xE4u && b <= 0xE7u) {
            imm_bytes = 1;
            ins->is_priv_or_bad = 1; /* in/out */
        } else if (b == 0xE8u) {
            imm_bytes = 4; /* call rel32 */
        } else if (b == 0xE9u) {
            imm_bytes = 4; /* jmp rel32 */
            ins->is_terminator = 1;
        } else if (b == 0xEBu) {
            imm_bytes = 1; /* jmp rel8 */
            ins->is_terminator = 1;
        } else if (b >= 0xECu && b <= 0xEFu) {
            ins->is_priv_or_bad = 1; /* in/out dx */
        } else if (b == 0xF4u) {
            ins->is_priv_or_bad = 1; /* hlt */
            ins->is_terminator = 1;
        } else if (b == 0xF6u || b == 0xF7u) {
            need_modrm = 1; /* imm depends on modrm.reg (/0 or /1 = test) */
        } else if (b == 0xFAu || b == 0xFBu) {
            ins->is_priv_or_bad = 1; /* cli/sti */
        } else if (b == 0xFEu || b == 0xFFu) {
            need_modrm = 1;
        }
    }

parse_modrm:
    if (need_modrm) {
        if (pos >= limit) return 0;
        uint8_t modrm = buf[pos++];
        ins->has_modrm = 1;
        ins->modrm = modrm;

        uint8_t mod = (uint8_t)((modrm >> 6) & 3u);
        uint8_t reg = (uint8_t)((modrm >> 3) & 7u);
        uint8_t rm  = (uint8_t)(modrm & 7u);

        if (ins->op_map == 0u && ins->op == 0xF6u && (reg == 0u || reg == 1u)) {
            imm_bytes = 1;
        } else if (ins->op_map == 0u && ins->op == 0xF7u && (reg == 0u || reg == 1u)) {
            imm_bytes = (ins->has_66 && !rex_w) ? 2 : 4;
        } else if (ins->op_map == 0u && ins->op == 0xFFu && (reg == 4u || reg == 5u)) {
            ins->is_terminator = 1; /* indirect jmp */
        }

        int disp_bytes = 0;
        if (mod != 3u) {
            if (rm == 4u) {
                if (pos >= limit) return 0;
                uint8_t sib = buf[pos++];
                ins->has_sib = 1;
                ins->sib = sib;
                uint8_t base = (uint8_t)(sib & 7u);
                if (mod == 0u && base == 5u) {
                    disp_bytes = 4;
                }
            } else if (mod == 0u && rm == 5u) {
                disp_bytes = 4;
            }
            if (mod == 1u) {
                disp_bytes = 1;
            } else if (mod == 2u) {
                disp_bytes = 4;
            }
        }

        if (disp_bytes > 0) {
            if (pos + (size_t)disp_bytes > limit) return 0;
            ins->disp_size = (uint8_t)disp_bytes;
            if (disp_bytes == 1) {
                ins->disp = (int64_t)(int8_t)buf[pos];
            } else {
                ins->disp = (int64_t)read_i32_le(&buf[pos]);
            }
            pos += (size_t)disp_bytes;
        }
    }

    if (imm_bytes > 0) {
        if (pos + (size_t)imm_bytes > limit) return 0;
        ins->imm_size = (uint8_t)imm_bytes;
        if (imm_bytes == 1) {
            ins->imm = (uint64_t)buf[pos];
        } else if (imm_bytes == 2) {
            ins->imm = (uint64_t)read_u16_le(&buf[pos]);
        } else if (imm_bytes == 4) {
            ins->imm = (uint64_t)read_u32_le(&buf[pos]);
        } else if (imm_bytes == 8) {
            ins->imm = read_u64_le(&buf[pos]);
        }
        pos += (size_t)imm_bytes;
    }

    if (pos == 0u || pos > 15u) return 0;
    ins->len = (uint8_t)pos;
    return (int)pos;
}

/* Abstract Value Lattice for Backward Dataflow */
typedef enum {
    AV_TOP = 0,
    AV_CONST = 1,
    AV_ARG = 2,       /* Unmodified incoming register arg (0..15) */
    AV_STACK_ARG = 3  /* Incoming stack slot [initial_rsp + off] */
} AbsKind;

typedef struct {
    AbsKind  kind;
    uint64_t val;     /* Concrete value (AV_CONST), reg id (AV_ARG), or offset (AV_STACK_ARG) */
    int      folded;  /* 1 if computed via arithmetic/bitwise/push-pop folding */
} AbsVal;

#define HP_ABS_STACK_SLOTS 16

typedef struct {
    AbsVal  regs[16];
    int64_t rsp_delta;  /* RSP offset relative to block entry RSP (0) */
    AbsVal  push_stack[HP_ABS_STACK_SLOTS];
    int     push_sp;
    /* Small local stack spill map for [rsp + off] (0..120) and [rbp - off] (-128..-8) */
    AbsVal  spill[16];
    int     spill_valid[16];
    AbsVal  rbp_spill[16];
    int     rbp_spill_valid[16];
} AbsState;

static void abs_state_init(AbsState *st) {
    memset(st, 0, sizeof(*st));
    for (int i = 0; i < 16; i++) {
        st->regs[i].kind = AV_ARG;
        st->regs[i].val = (uint64_t)i;
        st->regs[i].folded = 0;
    }
    st->rsp_delta = 0;
    st->push_sp = 0;
}

static inline int64_t sign_ext_imm(uint64_t imm, uint8_t imm_size) {
    if (imm_size == 1u) return (int64_t)(int8_t)(imm & 0xFFu);
    if (imm_size == 2u) return (int64_t)(int16_t)(imm & 0xFFFFu);
    if (imm_size == 4u) return (int64_t)(int32_t)(imm & 0xFFFFFFFFu);
    return (int64_t)imm;
}

static inline void write_reg_sized(AbsState *st, int r, uint64_t v, int folded,
                                   uint8_t rex_w, uint8_t has_66) {
    if (r < 0 || r >= 16) return;
    if (rex_w) {
        st->regs[r].kind = AV_CONST;
        st->regs[r].val = v;
        st->regs[r].folded = folded;
    } else if (has_66) {
        if (st->regs[r].kind == AV_CONST) {
            st->regs[r].val = (st->regs[r].val & ~0xFFFFULL) | (v & 0xFFFFULL);
            st->regs[r].folded |= folded;
        } else {
            st->regs[r].kind = AV_TOP;
        }
    } else {
        /* 32-bit write zero-extends to 64 bits */
        st->regs[r].kind = AV_CONST;
        st->regs[r].val = v & 0xFFFFFFFFULL;
        st->regs[r].folded = folded;
    }
}

static inline void write_reg8_low(AbsState *st, int r, uint8_t v, int folded) {
    if (r < 0 || r >= 16) return;
    if (st->regs[r].kind == AV_CONST) {
        st->regs[r].val = (st->regs[r].val & ~0xFFULL) | (uint64_t)v;
        st->regs[r].folded |= folded;
    } else {
        st->regs[r].kind = AV_TOP;
    }
}

static void apply_alu_op(AbsState *st, int dst, int alu_op, uint64_t rhs,
                         uint8_t rex_w, uint8_t has_66) {
    if (dst < 0 || dst >= 16) return;
    if (st->regs[dst].kind != AV_CONST) {
        st->regs[dst].kind = AV_TOP;
        return;
    }
    uint64_t lhs = st->regs[dst].val;
    if (!rex_w && !has_66) {
        lhs &= 0xFFFFFFFFULL;
        rhs &= 0xFFFFFFFFULL;
    } else if (!rex_w && has_66) {
        lhs &= 0xFFFFULL;
        rhs &= 0xFFFFULL;
    }
    uint64_t res = 0;
    switch (alu_op) {
        case 0: res = lhs + rhs; break; /* ADD */
        case 1: res = lhs | rhs; break; /* OR  */
        case 4: res = lhs & rhs; break; /* AND */
        case 5: res = lhs - rhs; break; /* SUB */
        case 6: res = lhs ^ rhs; break; /* XOR */
        case 7: return;                 /* CMP: does not modify dst */
        default:
            st->regs[dst].kind = AV_TOP;
            return;
    }
    write_reg_sized(st, dst, res, 1, rex_w, has_66);
}

static void abs_step(AbsState *st, const X86Insn *ins, uint64_t ins_vaddr) {
    uint8_t rex_w = (uint8_t)((ins->rex >> 3) & 1u);
    uint8_t rex_r = (uint8_t)((ins->rex >> 2) & 1u);
    uint8_t rex_x = (uint8_t)((ins->rex >> 1) & 1u);
    uint8_t rex_b = (uint8_t)(ins->rex & 1u);

    uint8_t mod = (uint8_t)((ins->modrm >> 6) & 3u);
    int reg = (int)(((ins->modrm >> 3) & 7u) | (rex_r << 3));
    int rm  = (int)((ins->modrm & 7u) | (rex_b << 3));

    if (ins->op_map == 0u) {
        uint8_t op = ins->op;

        /* mov r32/r64, imm (B8+r) */
        if (op >= 0xB8u && op <= 0xBFu) {
            int r = (int)((op - 0xB8u) | (rex_b << 3));
            write_reg_sized(st, r, ins->imm, 0, rex_w, ins->has_66);
            return;
        }

        /* mov r8, imm8 (B0+r) */
        if (op >= 0xB0u && op <= 0xB7u) {
            int raw = (int)(op - 0xB0u);
            if (ins->rex == 0u && raw >= 4) {
                /* AH, CH, DH, BH */
                int r = raw - 4;
                if (st->regs[r].kind == AV_CONST) {
                    st->regs[r].val = (st->regs[r].val & ~0xFF00ULL) | ((ins->imm & 0xFFULL) << 8);
                    st->regs[r].folded = 1;
                } else {
                    st->regs[r].kind = AV_TOP;
                }
            } else {
                int r = raw | (rex_b << 3);
                write_reg8_low(st, r, (uint8_t)ins->imm, 0);
            }
            return;
        }

        /* C7 /0: mov r/m, signext(imm32/16) */
        if (op == 0xC7u && ((ins->modrm >> 3) & 7u) == 0u) {
            int64_t sv = sign_ext_imm(ins->imm, ins->imm_size);
            if (mod == 3u) {
                write_reg_sized(st, rm, (uint64_t)sv, 0, rex_w, ins->has_66);
            } else if (ins->has_sib && rex_b == 0u && (ins->sib & 7u) == 4u && ((ins->sib >> 3) & 7u) == 4u) {
                /* mov [rsp + disp], imm */
                int64_t slot = (st->rsp_delta + ins->disp);
                if (slot >= 0 && slot < 128 && (slot & 7) == 0) {
                    int idx = (int)(slot >> 3);
                    st->spill[idx].kind = AV_CONST;
                    st->spill[idx].val = (uint64_t)sv;
                    st->spill[idx].folded = 0;
                    st->spill_valid[idx] = 1;
                }
            } else if (!ins->has_sib && rex_b == 0u && (ins->modrm & 7u) == 5u && mod != 0u) {
                /* mov [rbp + disp], imm (disp < 0 for local vars) */
                int64_t off = -ins->disp;
                if (off >= 4 && off <= 64 && (off & 3) == 0) {
                    int idx = (int)((off - 4) >> 2);
                    if (idx >= 0 && idx < 16) {
                        st->rbp_spill[idx].kind = AV_CONST;
                        st->rbp_spill[idx].val = (uint64_t)sv;
                        st->rbp_spill[idx].folded = 0;
                        st->rbp_spill_valid[idx] = 1;
                    }
                }
            }
            return;
        }

        /* C6 /0: mov r/m8, imm8 */
        if (op == 0xC6u && ((ins->modrm >> 3) & 7u) == 0u && mod == 3u) {
            write_reg8_low(st, rm, (uint8_t)ins->imm, 0);
            return;
        }

        /* 89 /r: mov r/m, reg */
        if (op == 0x89u) {
            if (mod == 3u) {
                if (st->regs[reg].kind == AV_CONST) {
                    write_reg_sized(st, rm, st->regs[reg].val, st->regs[reg].folded, rex_w, ins->has_66);
                } else if (st->regs[reg].kind == AV_ARG || st->regs[reg].kind == AV_STACK_ARG) {
                    st->regs[rm] = st->regs[reg];
                } else {
                    st->regs[rm].kind = AV_TOP;
                }
            } else if (ins->has_sib && rex_b == 0u && (ins->sib & 7u) == 4u && ((ins->sib >> 3) & 7u) == 4u) {
                /* mov [rsp + disp], reg */
                int64_t slot = st->rsp_delta + ins->disp;
                if (slot >= 0 && slot < 128 && (slot & 7) == 0) {
                    int idx = (int)(slot >> 3);
                    st->spill[idx] = st->regs[reg];
                    st->spill_valid[idx] = 1;
                }
            } else if (!ins->has_sib && rex_b == 0u && (ins->modrm & 7u) == 5u && mod != 0u) {
                /* mov [rbp + disp], reg */
                int64_t off = -ins->disp;
                if (off >= 4 && off <= 64 && (off & 3) == 0) {
                    int idx = (int)((off - 4) >> 2);
                    if (idx >= 0 && idx < 16) {
                        st->rbp_spill[idx] = st->regs[reg];
                        st->rbp_spill_valid[idx] = 1;
                    }
                }
            }
            return;
        }

        /* 8B /r: mov reg, r/m */
        if (op == 0x8Bu) {
            if (mod == 3u) {
                if (st->regs[rm].kind == AV_CONST) {
                    write_reg_sized(st, reg, st->regs[rm].val, st->regs[rm].folded, rex_w, ins->has_66);
                } else if (st->regs[rm].kind == AV_ARG || st->regs[rm].kind == AV_STACK_ARG) {
                    st->regs[reg] = st->regs[rm];
                } else {
                    st->regs[reg].kind = AV_TOP;
                }
            } else if (ins->has_sib && rex_b == 0u && (ins->sib & 7u) == 4u && ((ins->sib >> 3) & 7u) == 4u) {
                /* mov reg, [rsp + disp]: check pushed stack slots first, then spill map */
                int resolved_push = 0;
                if (ins->disp >= 0 && (ins->disp & 7) == 0) {
                    int depth = (int)(ins->disp >> 3);
                    if (depth < st->push_sp) {
                        AbsVal pv = st->push_stack[st->push_sp - 1 - depth];
                        if (pv.kind == AV_CONST) {
                            write_reg_sized(st, reg, pv.val, 1, rex_w, ins->has_66);
                        } else {
                            st->regs[reg] = pv;
                        }
                        resolved_push = 1;
                    }
                }
                if (!resolved_push) {
                    int64_t slot = st->rsp_delta + ins->disp;
                    if (slot >= 0 && slot < 128 && (slot & 7) == 0 && st->spill_valid[slot >> 3]) {
                        st->regs[reg] = st->spill[slot >> 3];
                    } else if (slot >= 0 && slot <= 128) {
                        st->regs[reg].kind = AV_STACK_ARG;
                        st->regs[reg].val = (uint64_t)slot;
                        st->regs[reg].folded = 0;
                    } else {
                        st->regs[reg].kind = AV_TOP;
                    }
                }
            } else if (!ins->has_sib && rex_b == 0u && (ins->modrm & 7u) == 5u && mod != 0u) {
                /* mov reg, [rbp + disp] */
                int64_t off = -ins->disp;
                if (off >= 4 && off <= 64 && (off & 3) == 0) {
                    int idx = (int)((off - 4) >> 2);
                    if (idx >= 0 && idx < 16 && st->rbp_spill_valid[idx]) {
                        st->regs[reg] = st->rbp_spill[idx];
                    } else {
                        st->regs[reg].kind = AV_TOP;
                    }
                } else {
                    st->regs[reg].kind = AV_TOP;
                }
            } else {
                st->regs[reg].kind = AV_TOP;
            }
            return;
        }

        /* 8D /r: lea reg, [mem] */
        if (op == 0x8Du && mod != 3u) {
            if (mod == 0u && (ins->modrm & 7u) == 5u) {
                /* RIP-relative LEA */
                uint64_t target = ins_vaddr + (uint64_t)ins->len + (uint64_t)ins->disp;
                write_reg_sized(st, reg, target, 1, rex_w, ins->has_66);
                return;
            }
            if (!ins->has_sib) {
                int base = (int)((ins->modrm & 7u) | (rex_b << 3));
                if (st->regs[base].kind == AV_CONST) {
                    uint64_t v = st->regs[base].val + (uint64_t)ins->disp;
                    write_reg_sized(st, reg, v, 1, rex_w, ins->has_66);
                } else {
                    st->regs[reg].kind = AV_TOP;
                }
            } else {
                int scale = 1 << ((ins->sib >> 6) & 3u);
                int idx   = (int)(((ins->sib >> 3) & 7u) | (rex_x << 3));
                int base  = (int)((ins->sib & 7u) | (rex_b << 3));
                bool has_base = !(mod == 0u && (ins->sib & 7u) == 5u);
                bool has_idx  = !(((ins->sib >> 3) & 7u) == 4u && rex_x == 0u);
                uint64_t acc = (uint64_t)ins->disp;
                bool ok = true;
                if (has_base) {
                    if (st->regs[base].kind == AV_CONST) acc += st->regs[base].val;
                    else ok = false;
                }
                if (has_idx && ok) {
                    if (st->regs[idx].kind == AV_CONST) acc += st->regs[idx].val * (uint64_t)scale;
                    else ok = false;
                }
                if (ok) {
                    write_reg_sized(st, reg, acc, 1, rex_w, ins->has_66);
                } else {
                    st->regs[reg].kind = AV_TOP;
                }
            }
            return;
        }

        /* 31/33 (xor) & 29/2B (sub) zeroing idioms & reg-reg ALU */
        if (op == 0x01u || op == 0x03u || op == 0x09u || op == 0x0Bu ||
            op == 0x21u || op == 0x23u || op == 0x29u || op == 0x2Bu ||
            op == 0x31u || op == 0x33u) {
            int alu_op = (op >> 3) & 7;
            int is_r_dst = (op & 2u) != 0u;
            if (mod == 3u) {
                int dst = is_r_dst ? reg : rm;
                int src = is_r_dst ? rm : reg;
                if ((alu_op == 6 || alu_op == 5) && dst == src) {
                    /* xor r, r or sub r, r => 0 */
                    write_reg_sized(st, dst, 0u, 0, rex_w, ins->has_66);
                } else if (st->regs[dst].kind == AV_CONST && st->regs[src].kind == AV_CONST) {
                    apply_alu_op(st, dst, alu_op, st->regs[src].val, rex_w, ins->has_66);
                } else {
                    st->regs[dst].kind = AV_TOP;
                }
            } else if (is_r_dst) {
                st->regs[reg].kind = AV_TOP;
            }
            return;
        }

        /* 05/0D/25/2D/35: ALU RAX/EAX, imm32/16 */
        if (op == 0x05u || op == 0x0Du || op == 0x25u || op == 0x2Du || op == 0x35u) {
            int alu_op = (op >> 3) & 7;
            uint64_t rhs = (uint64_t)sign_ext_imm(ins->imm, ins->imm_size);
            apply_alu_op(st, 0, alu_op, rhs, rex_w, ins->has_66);
            return;
        }

        /* 04/0C/24/2C/34: ALU AL, imm8 */
        if (op == 0x04u || op == 0x0Cu || op == 0x24u || op == 0x2Cu || op == 0x34u) {
            if (st->regs[0].kind == AV_CONST) {
                uint8_t al = (uint8_t)(st->regs[0].val & 0xFFu);
                uint8_t iv = (uint8_t)(ins->imm & 0xFFu);
                int alu_op = (op >> 3) & 7;
                if (alu_op == 0) al = (uint8_t)(al + iv);
                else if (alu_op == 1) al = (uint8_t)(al | iv);
                else if (alu_op == 4) al = (uint8_t)(al & iv);
                else if (alu_op == 5) al = (uint8_t)(al - iv);
                else if (alu_op == 6) al = (uint8_t)(al ^ iv);
                write_reg8_low(st, 0, al, 1);
            }
            return;
        }

        /* 81 /0..7 & 83 /0..7: ALU r/m, imm */
        if (op == 0x81u || op == 0x83u) {
            int alu_op = (ins->modrm >> 3) & 7;
            int64_t sv = sign_ext_imm(ins->imm, ins->imm_size);
            if (mod == 3u) {
                if (rm == 4 && alu_op == 5) {
                    /* sub rsp, imm */
                    st->rsp_delta -= sv;
                } else if (rm == 4 && alu_op == 0) {
                    /* add rsp, imm: also pop corresponding push_stack slots */
                    st->rsp_delta += sv;
                    if (sv > 0 && (sv & 7) == 0) {
                        int pop_cnt = (int)(sv >> 3);
                        st->push_sp = (pop_cnt < st->push_sp) ? (st->push_sp - pop_cnt) : 0;
                    }
                }
                apply_alu_op(st, rm, alu_op, (uint64_t)sv, rex_w, ins->has_66);
            }
            return;
        }

        /* 80 /0..7: ALU r/m8, imm8 */
        if (op == 0x80u && mod == 3u) {
            int alu_op = (ins->modrm >> 3) & 7;
            if (alu_op != 7 && st->regs[rm].kind == AV_CONST) {
                uint8_t lo = (uint8_t)(st->regs[rm].val & 0xFFu);
                uint8_t iv = (uint8_t)(ins->imm & 0xFFu);
                if (alu_op == 0) lo = (uint8_t)(lo + iv);
                else if (alu_op == 1) lo = (uint8_t)(lo | iv);
                else if (alu_op == 4) lo = (uint8_t)(lo & iv);
                else if (alu_op == 5) lo = (uint8_t)(lo - iv);
                else if (alu_op == 6) lo = (uint8_t)(lo ^ iv);
                write_reg8_low(st, rm, lo, 1);
            }
            return;
        }

        /* C1 /0,/1,/4,/5,/7 & D1 /0,/1,/4,/5,/7: rol / ror / shl / shr / sar */
        if ((op == 0xC1u || op == 0xD1u) && mod == 3u) {
            int sop = (ins->modrm >> 3) & 7;
            unsigned int cnt = (op == 0xD1u) ? 1u : (unsigned int)(ins->imm & (rex_w ? 63u : 31u));
            if (st->regs[rm].kind == AV_CONST) {
                uint64_t v = st->regs[rm].val;
                if (!rex_w) v &= 0xFFFFFFFFULL;
                if (sop == 0) {
                    /* rol */
                    if (rex_w) {
                        unsigned int c = cnt & 63u;
                        v = (c == 0u) ? v : ((v << c) | (v >> (64u - c)));
                    } else {
                        unsigned int c = cnt & 31u;
                        uint32_t v32 = (uint32_t)v;
                        v = (c == 0u) ? (uint64_t)v32 : (uint64_t)((v32 << c) | (v32 >> (32u - c)));
                    }
                    write_reg_sized(st, rm, v, 1, rex_w, ins->has_66);
                } else if (sop == 1) {
                    /* ror */
                    if (rex_w) {
                        unsigned int c = cnt & 63u;
                        v = (c == 0u) ? v : ((v >> c) | (v << (64u - c)));
                    } else {
                        unsigned int c = cnt & 31u;
                        uint32_t v32 = (uint32_t)v;
                        v = (c == 0u) ? (uint64_t)v32 : (uint64_t)((v32 >> c) | (v32 << (32u - c)));
                    }
                    write_reg_sized(st, rm, v, 1, rex_w, ins->has_66);
                } else if (sop == 4) {
                    v = (cnt >= 64u) ? 0u : (v << cnt);
                    write_reg_sized(st, rm, v, 1, rex_w, ins->has_66);
                } else if (sop == 5) {
                    v = (cnt >= 64u) ? 0u : (v >> cnt);
                    write_reg_sized(st, rm, v, 1, rex_w, ins->has_66);
                } else if (sop == 7) {
                    if (rex_w) {
                        v = (uint64_t)((int64_t)v >> cnt);
                    } else {
                        v = (uint64_t)(uint32_t)((int32_t)(uint32_t)v >> cnt);
                    }
                    write_reg_sized(st, rm, v, 1, rex_w, ins->has_66);
                } else {
                    st->regs[rm].kind = AV_TOP;
                }
            }
            return;
        }

        /* FF /0 (inc) & FF /1 (dec) */
        if (op == 0xFFu && mod == 3u) {
            int sub = (ins->modrm >> 3) & 7;
            if (sub == 0) {
                apply_alu_op(st, rm, 0, 1u, rex_w, ins->has_66);
            } else if (sub == 1) {
                apply_alu_op(st, rm, 5, 1u, rex_w, ins->has_66);
            }
            return;
        }

        /* F7 /2 (not) & F7 /3 (neg) */
        if (op == 0xF7u && mod == 3u) {
            int sub = (ins->modrm >> 3) & 7;
            if (sub == 2 && st->regs[rm].kind == AV_CONST) {
                write_reg_sized(st, rm, ~st->regs[rm].val, 1, rex_w, ins->has_66);
            } else if (sub == 3 && st->regs[rm].kind == AV_CONST) {
                write_reg_sized(st, rm, (uint64_t)(0ULL - st->regs[rm].val), 1, rex_w, ins->has_66);
            } else if (sub >= 4) {
                st->regs[0].kind = AV_TOP;
                st->regs[2].kind = AV_TOP;
            }
            return;
        }

        /* 69 / 6B: imul reg, r/m, imm */
        if (op == 0x69u || op == 0x6Bu) {
            if (mod == 3u && st->regs[rm].kind == AV_CONST) {
                int64_t sv = sign_ext_imm(ins->imm, ins->imm_size);
                uint64_t v = st->regs[rm].val * (uint64_t)sv;
                write_reg_sized(st, reg, v, 1, rex_w, ins->has_66);
            } else {
                st->regs[reg].kind = AV_TOP;
            }
            return;
        }

        /* 6A (push imm8) & 68 (push imm32) */
        if (op == 0x6Au || op == 0x68u) {
            int64_t sv = sign_ext_imm(ins->imm, ins->imm_size);
            st->rsp_delta -= 8;
            if (st->push_sp < HP_ABS_STACK_SLOTS) {
                st->push_stack[st->push_sp].kind = AV_CONST;
                st->push_stack[st->push_sp].val = (uint64_t)sv;
                st->push_stack[st->push_sp].folded = 1;
                st->push_sp++;
            }
            return;
        }

        /* 50..57: push reg */
        if (op >= 0x50u && op <= 0x57u) {
            int r = (int)((op - 0x50u) | (rex_b << 3));
            st->rsp_delta -= 8;
            if (st->push_sp < HP_ABS_STACK_SLOTS) {
                st->push_stack[st->push_sp] = st->regs[r];
                st->push_sp++;
            }
            return;
        }

        /* 58..5F: pop reg */
        if (op >= 0x58u && op <= 0x5Fu) {
            int r = (int)((op - 0x58u) | (rex_b << 3));
            st->rsp_delta += 8;
            if (st->push_sp > 0) {
                st->push_sp--;
                st->regs[r] = st->push_stack[st->push_sp];
            } else {
                st->regs[r].kind = AV_TOP;
            }
            return;
        }

        /* 87 /r & 91..97: xchg */
        if (op == 0x87u && mod == 3u) {
            AbsVal tmp = st->regs[reg];
            st->regs[reg] = st->regs[rm];
            st->regs[rm] = tmp;
            return;
        }
        if (op >= 0x91u && op <= 0x97u) {
            int r = (int)((op - 0x90u) | (rex_b << 3));
            AbsVal tmp = st->regs[0];
            st->regs[0] = st->regs[r];
            st->regs[r] = tmp;
            return;
        }

        /* 99: cdq / cqo */
        if (op == 0x99u) {
            if (st->regs[0].kind == AV_CONST) {
                int neg = rex_w ? ((st->regs[0].val >> 63) != 0u)
                                : (((st->regs[0].val >> 31) & 1u) != 0u);
                write_reg_sized(st, 2, neg ? ~0ULL : 0ULL, 1, rex_w, 0);
            } else {
                st->regs[2].kind = AV_TOP;
            }
            return;
        }

        /* E8: call rel32 clobbers caller-saved registers (RAX, RCX, RDX, RSI, RDI, R8..R11) */
        if (op == 0xE8u) {
            static const int caller_saved[9] = {0, 1, 2, 6, 7, 8, 9, 10, 11};
            for (int i = 0; i < 9; i++) {
                st->regs[caller_saved[i]].kind = AV_TOP;
            }
            return;
        }

        /* 63: movsxd reg, r/m32 */
        if (op == 0x63u) {
            if (mod == 3u && st->regs[rm].kind == AV_CONST) {
                int64_t sv = (int64_t)(int32_t)(uint32_t)st->regs[rm].val;
                write_reg_sized(st, reg, (uint64_t)sv, st->regs[rm].folded, 1, 0);
            } else if (mod == 3u && st->regs[rm].kind == AV_ARG) {
                st->regs[reg] = st->regs[rm];
            } else {
                st->regs[reg].kind = AV_TOP;
            }
            return;
        }
    } else if (ins->op_map == 1u) {
        /* 0F B6 / 0F B7: movzx reg, r/m8 or r/m16 */
        if (ins->op == 0xB6u || ins->op == 0xB7u) {
            if (mod == 3u && st->regs[rm].kind == AV_CONST) {
                uint64_t mask = (ins->op == 0xB6u) ? 0xFFULL : 0xFFFFULL;
                write_reg_sized(st, reg, st->regs[rm].val & mask, st->regs[rm].folded, rex_w, ins->has_66);
            } else {
                st->regs[reg].kind = AV_TOP;
            }
            return;
        }
        /* 0F BE / 0F BF: movsx */
        if (ins->op == 0xBEu || ins->op == 0xBFu) {
            if (mod == 3u && st->regs[rm].kind == AV_CONST) {
                int64_t sv = (ins->op == 0xBEu)
                    ? (int64_t)(int8_t)(st->regs[rm].val & 0xFFu)
                    : (int64_t)(int16_t)(st->regs[rm].val & 0xFFFFu);
                write_reg_sized(st, reg, (uint64_t)sv, st->regs[rm].folded, rex_w, ins->has_66);
            } else {
                st->regs[reg].kind = AV_TOP;
            }
            return;
        }
        /* 0F C8..CF: bswap r32/r64 */
        if (ins->op >= 0xC8u && ins->op <= 0xCFu) {
            int r = (int)((ins->op - 0xC8u) | (rex_b << 3));
            if (st->regs[r].kind == AV_CONST) {
                if (rex_w) {
                    uint64_t x = st->regs[r].val;
                    uint64_t sw = ((x & 0x00000000000000FFULL) << 56) |
                                  ((x & 0x000000000000FF00ULL) << 40) |
                                  ((x & 0x0000000000FF0000ULL) << 24) |
                                  ((x & 0x00000000FF000000ULL) << 8)  |
                                  ((x & 0x000000FF00000000ULL) >> 8)  |
                                  ((x & 0x0000FF0000000000ULL) >> 24) |
                                  ((x & 0x00FF000000000000ULL) >> 40) |
                                  ((x & 0xFF00000000000000ULL) >> 56);
                    write_reg_sized(st, r, sw, 1, 1, 0);
                } else {
                    uint32_t x = (uint32_t)(st->regs[r].val & 0xFFFFFFFFULL);
                    uint32_t sw = ((x & 0x000000FFu) << 24) |
                                  ((x & 0x0000FF00u) << 8)  |
                                  ((x & 0x00FF0000u) >> 8)  |
                                  ((x & 0xFF000000u) >> 24);
                    write_reg_sized(st, r, (uint64_t)sw, 1, 0, 0);
                }
            }
            return;
        }
        /* 0F AF: imul reg, r/m */
        if (ins->op == 0xAFu) {
            if (mod == 3u && st->regs[reg].kind == AV_CONST && st->regs[rm].kind == AV_CONST) {
                write_reg_sized(st, reg, st->regs[reg].val * st->regs[rm].val, 1, rex_w, ins->has_66);
            } else {
                st->regs[reg].kind = AV_TOP;
            }
            return;
        }
    }
}

/* Record or merge a resolved syscall entry */
static void record_syscall(HpSyscallSummary *out, int32_t nr, uint32_t flags,
                           uint64_t site_vaddr, uint64_t wrapper_vaddr,
                           const AbsState *st) {
    if (nr < 0 || nr > 512) return;

    uint64_t arg_rdi = 0, arg_rdx = 0, arg_r8 = 0;
    if (st != NULL) {
        if (st->regs[7].kind == AV_CONST) {
            flags |= HP_SC_FLAG_ARG_RDI;
            arg_rdi = st->regs[7].val;
        }
        if (st->regs[2].kind == AV_CONST) {
            flags |= HP_SC_FLAG_ARG_RDX;
            arg_rdx = st->regs[2].val;
        }
        if (st->regs[8].kind == AV_CONST) {
            flags |= HP_SC_FLAG_ARG_R8;
            arg_r8 = st->regs[8].val;
        }
    }

    uint32_t abi_bit = flags & HP_SC_FLAG_INT80;
    for (uint32_t i = 0; i < out->entry_count; i++) {
        if (out->entries[i].nr == nr && (out->entries[i].flags & HP_SC_FLAG_INT80) == abi_bit) {
            out->entries[i].flags |= flags;
            out->entries[i].hit_count++;
            if ((flags & HP_SC_FLAG_ARG_RDI) && !(out->entries[i].flags & HP_SC_FLAG_ARG_RDI)) {
                out->entries[i].arg_rdi = arg_rdi;
            }
            if ((flags & HP_SC_FLAG_ARG_RDX) && (arg_rdx & 4u)) {
                out->entries[i].arg_rdx = arg_rdx; /* prioritize PROT_EXEC observation */
            }
            if ((flags & HP_SC_FLAG_ARG_R8) && (arg_r8 & 0x1000u)) {
                out->entries[i].arg_r8 = arg_r8; /* prioritize AT_EMPTY_PATH */
            }
            return;
        }
    }

    if (out->entry_count < HP_MAX_SYSCALL_ENTRIES) {
        HpSyscallEntry *e = &out->entries[out->entry_count++];
        e->nr = nr;
        e->flags = flags;
        e->site_vaddr = site_vaddr;
        e->wrapper_vaddr = wrapper_vaddr;
        e->arg_rdi = arg_rdi;
        e->arg_rdx = arg_rdx;
        e->arg_r8 = arg_r8;
        e->hit_count = 1u;
    }
}

/* Score and execute backward window ending at target_off (which is 0f 05, cd 80, or e8 call).
 * Returns 1 if a valid decode chain was found, filling best_state and best_bb_start. */
static int analyze_backward_window(const uint8_t *code, size_t code_len, uint64_t vaddr,
                                   size_t target_off, size_t max_back,
                                   int check_reg, AbsState *best_state,
                                   size_t *best_bb_start, int *best_score_out) {
    size_t win_start = (target_off > max_back) ? (target_off - max_back) : 0u;

    int best_score = -100000;
    int found = 0;
    AbsState best_st;
    abs_state_init(&best_st);
    size_t best_start = target_off;

    X86Insn chain[64];
    size_t  chain_off[64];

    for (size_t s = win_start; s <= target_off; s++) {
        size_t pos = s;
        int nins = 0;
        int ok = 1;
        while (pos < target_off) {
            if (nins >= 64) {
                ok = 0;
                break;
            }
            X86Insn ins;
            int ilen = decode_x86_64(&code[pos], target_off - pos, &ins);
            if (ilen <= 0 || pos + (size_t)ilen > target_off) {
                ok = 0;
                break;
            }
            chain[nins] = ins;
            chain_off[nins] = pos;
            nins++;
            pos += (size_t)ilen;
        }
        if (!ok || pos != target_off) {
            continue;
        }

        /* Trim chain to start after the last terminator (ret/jmp/int3/hlt/ud2)
         * and skip leading inter-function NOP alignment padding (90, 0f 1f). */
        int bb_idx = 0;
        for (int i = nins - 1; i >= 0; i--) {
            if (chain[i].is_terminator) {
                bb_idx = i + 1;
                break;
            }
        }
        while (bb_idx < nins &&
               ((chain[bb_idx].op_map == 0u && chain[bb_idx].op == 0x90u && chain[bb_idx].rex == 0u) ||
                (chain[bb_idx].op_map == 1u && chain[bb_idx].op == 0x1Fu))) {
            bb_idx++;
        }

        int bb_len = nins - bb_idx;
        size_t bb_off = (bb_len > 0) ? chain_off[bb_idx] : target_off;

        int score = 0;
        for (int i = bb_idx; i < nins; i++) {
            const X86Insn *ins = &chain[i];
            if (ins->is_priv_or_bad) {
                score -= 12;
            } else if (ins->op_map == 0u &&
                       ((ins->op >= 0xB8u && ins->op <= 0xBFu) ||
                        ins->op == 0x89u || ins->op == 0x8Bu || ins->op == 0x8Du ||
                        ins->op == 0x31u || ins->op == 0x33u || ins->op == 0xC7u ||
                        ins->op == 0x81u || ins->op == 0x83u || ins->op == 0x05u ||
                        ins->op == 0x2Du || ins->op == 0x35u || ins->op == 0x6Au ||
                        ins->op == 0x68u || (ins->op >= 0x50u && ins->op <= 0x5Fu) ||
                        ins->op == 0x90u || ins->op == 0xC1u)) {
                score += 4;
            } else {
                score += 1;
            }
        }

        /* Bonus for clean function/block boundary right before bb_off */
        if (bb_off == 0u) {
            score += 12;
        } else {
            uint8_t prev_b = code[bb_off - 1u];
            if (prev_b == 0xC3u || prev_b == 0xCCu || prev_b == 0x90u) {
                score += 12;
            }
            if (bb_off + 4u <= code_len &&
                code[bb_off] == 0xF3u && code[bb_off + 1u] == 0x0Fu &&
                code[bb_off + 2u] == 0x1Eu && code[bb_off + 3u] == 0xFAu) {
                score += 15; /* endbr64 */
            } else if (bb_off < code_len && code[bb_off] == 0x55u) {
                score += 6; /* push rbp */
            }
        }

        AbsState st;
        abs_state_init(&st);
        for (int i = bb_idx; i < nins; i++) {
            abs_step(&st, &chain[i], vaddr + (uint64_t)chain_off[i]);
        }

        if (check_reg >= 0 && check_reg < 16) {
            if (st.regs[check_reg].kind == AV_CONST && st.regs[check_reg].val <= 512u) {
                score += 14;
            } else if (st.regs[check_reg].kind == AV_ARG || st.regs[check_reg].kind == AV_STACK_ARG) {
                score += 6;
            }
        }

        if (!found || score > best_score) {
            found = 1;
            best_score = score;
            best_st = st;
            best_start = bb_off;
        }
    }

    if (found) {
        *best_state = best_st;
        *best_bb_start = best_start;
        if (best_score_out != NULL) *best_score_out = best_score;
    }
    return found;
}

/* Check if `target_off` lies strictly inside a multi-byte instruction starting just before it
 * (e.g., `mov eax, 0x0000050f` has `0f 05` inside its immediate!). */
static int is_embedded_in_imm_or_disp(const uint8_t *code, size_t code_len, size_t target_off) {
    /* Only trigger if a clean multi-instruction chain from a prologue/boundary steps right OVER target_off
     * AND immediately after that stepping instruction is another valid instruction. */
    size_t back = target_off < 8u ? target_off : 8u;
    for (size_t d = 1u; d <= back; d++) {
        size_t p = target_off - d;
        X86Insn ins;
        int ilen = decode_x86_64(&code[p], code_len - p, &ins);
        if (ilen > 0 && p + (size_t)ilen > target_off && !ins.is_priv_or_bad) {
            /* Specifically check classic immediate/displacement carriers: mov r,imm (B8..BF, C7),
             * lea/mov with disp32, call/jmp rel32 (E8/E9) */
            if (ins.op_map == 0u &&
                ((ins.op >= 0xB8u && ins.op <= 0xBFu) || ins.op == 0xC7u ||
                 ins.op == 0xE8u || ins.op == 0xE9u || ins.op == 0x8Du ||
                 ins.op == 0x8Bu || ins.op == 0x89u || ins.op == 0x68u)) {
                /* Verify byte right before p looks like a plausible boundary or previous valid insn */
                if (p == 0u || code[p - 1u] == 0x90u || code[p - 1u] == 0xC3u || code[p - 1u] == 0xCCu) {
                    return 1;
                }
            }
        }
    }
    return 0;
}

typedef struct {
    size_t  entry_lo;
    size_t  entry_hi;
    size_t  site_off;
    AbsKind expected_kind;
    int     expected_reg;
    int64_t expected_stack_off;
    uint32_t callsites_matched;
} SyscallWrapper;

#define HP_MAX_WRAPPERS 32u

int hp_extract_x86_64_syscalls(const uint8_t *code, size_t len, uint64_t vaddr, HpSyscallSummary *out) {
    if (out == NULL) return -1;
    memset(out, 0, sizeof(*out));
    if (code == NULL || len < 2u) return 0;

    SyscallWrapper wrappers[HP_MAX_WRAPPERS];
    uint32_t wrapper_cnt = 0;

    /* Pass 1: Locate all 0f 05 (syscall) and cd 80 (int 0x80) sites */
    for (size_t i = 0; i + 1u < len; i++) {
        int is_syscall = (code[i] == 0x0Fu && code[i + 1u] == 0x05u);
        int is_int80   = (code[i] == 0xCDu && code[i + 1u] == 0x80u);
        if (!is_syscall && !is_int80) continue;

        /* Validate instruction immediately following site (if not EOF) */
        int post_ok = 1;
        if (i + 2u < len) {
            X86Insn post_ins;
            int plen = decode_x86_64(&code[i + 2u], len - (i + 2u), &post_ins);
            if (plen <= 0 || post_ins.is_priv_or_bad) {
                post_ok = 0;
            }
        }

        AbsState st;
        size_t bb_start = i;
        int best_score = 0;
        int ok = analyze_backward_window(code, len, vaddr, i, 96u, 0, &st, &bb_start, &best_score);
        if (!ok) continue;

        /* Reject obvious non-code bytes (embedded inside imm/disp with poor score and unresolved RAX) */
        if (st.regs[0].kind == AV_TOP && (!post_ok || best_score < 6)) {
            continue;
        }
        if (is_embedded_in_imm_or_disp(code, len, i) && st.regs[0].kind != AV_CONST) {
            continue;
        }

        if (is_syscall) {
            out->total_syscall_sites++;
        } else {
            out->total_int80_sites++;
        }

        uint32_t abi_flag = is_int80 ? HP_SC_FLAG_INT80 : 0u;

        if (st.regs[0].kind == AV_CONST && st.regs[0].val <= 512u) {
            uint32_t fl = abi_flag | (st.regs[0].folded ? HP_SC_FLAG_FOLDED : HP_SC_FLAG_DIRECT);
            if (st.regs[0].folded) {
                out->resolved_folded_sites++;
            } else {
                out->resolved_direct_sites++;
            }
            record_syscall(out, (int32_t)st.regs[0].val, fl, vaddr + (uint64_t)i, 0u, &st);
        } else if (is_syscall &&
                   (st.regs[0].kind == AV_ARG || st.regs[0].kind == AV_STACK_ARG) &&
                   wrapper_cnt < HP_MAX_WRAPPERS) {
            /* Candidate syscall wrapper function! Find enclosing function entry without crossing ret/int3 */
            size_t func_start = bb_start;
            size_t scan_lim = (bb_start > 48u) ? (bb_start - 48u) : 0u;
            for (size_t k = bb_start; k > scan_lim; k--) {
                uint8_t prev = code[k - 1u];
                if (prev == 0xC3u || prev == 0xCCu) {
                    func_start = k;
                    while (func_start < bb_start && code[func_start] == 0x90u) {
                        func_start++;
                    }
                    break;
                }
                if (k >= 4u && code[k - 4u] == 0xF3u && code[k - 3u] == 0x0Fu &&
                    code[k - 2u] == 0x1Eu && code[k - 1u] == 0xFAu) {
                    func_start = k - 4u;
                    break;
                }
            }

            size_t lo = (func_start > 16u) ? (func_start - 16u) : 0u;
            /* Do not extend lo across a ret/int3 boundary before func_start */
            for (size_t k = func_start; k > lo; k--) {
                if (code[k - 1u] == 0xC3u || code[k - 1u] == 0xCCu) {
                    lo = k;
                    break;
                }
            }

            SyscallWrapper *w = &wrappers[wrapper_cnt++];
            w->entry_lo = lo;
            w->entry_hi = i; /* allow calls targeting prologue, bb_start, or direct syscall stub */
            w->site_off = i;
            w->expected_kind = st.regs[0].kind;
            w->expected_reg = (st.regs[0].kind == AV_ARG) ? (int)st.regs[0].val : -1;
            /* Caller's [rsp + off] before `call` becomes [rsp + off + 8] inside callee */
            w->expected_stack_off = (st.regs[0].kind == AV_STACK_ARG)
                                    ? ((int64_t)st.regs[0].val - 8) : -1;
            w->callsites_matched = 0;
            out->wrappers_detected++;
        } else {
            out->unresolved_sites++;
        }
    }

    /* Pass 2: 1-hop `call rel32` (E8 disp32) resolution for all detected syscall wrappers */
    if (wrapper_cnt > 0u && len >= 5u) {
        for (size_t pos = 0; pos + 5u <= len; pos++) {
            if (code[pos] != 0xE8u) continue;
            int32_t rel = read_i32_le(&code[pos + 1u]);
            int64_t tgt = (int64_t)pos + 5 + (int64_t)rel;
            if (tgt < 0 || (uint64_t)tgt >= (uint64_t)len) continue;
            size_t utgt = (size_t)tgt;

            for (uint32_t widx = 0; widx < wrapper_cnt; widx++) {
                SyscallWrapper *w = &wrappers[widx];
                if (utgt < w->entry_lo || utgt > w->entry_hi) continue;
                if (w->callsites_matched >= 512u) continue;

                AbsState cst;
                size_t cbb = pos;
                int cscore = 0;
                int target_reg = (w->expected_kind == AV_ARG) ? w->expected_reg : -1;
                if (!analyze_backward_window(code, len, vaddr, pos, 96u,
                                             target_reg, &cst, &cbb, &cscore)) {
                    continue;
                }

                AbsVal nr_val;
                nr_val.kind = AV_TOP;
                nr_val.val = 0;
                nr_val.folded = 0;

                if (w->expected_kind == AV_ARG && w->expected_reg >= 0 && w->expected_reg < 16) {
                    nr_val = cst.regs[w->expected_reg];
                } else if (w->expected_kind == AV_STACK_ARG &&
                           w->expected_stack_off >= 0 && w->expected_stack_off < 128 &&
                           (w->expected_stack_off & 7) == 0) {
                    int sidx = (int)(w->expected_stack_off >> 3);
                    if (cst.spill_valid[sidx]) {
                        nr_val = cst.spill[sidx];
                    }
                }

                w->callsites_matched++;
                if (nr_val.kind == AV_CONST && nr_val.val <= 512u) {
                    uint32_t fl = HP_SC_FLAG_WRAPPER_1HOP | (nr_val.folded ? HP_SC_FLAG_FOLDED : 0u);
                    out->resolved_wrapper_callsites++;
                    /* For SysV syscall(nr=RDI, a1=RSI, a2=RDX, a3=RCX), remap args cleanly */
                    AbsState mapped = cst;
                    if (w->expected_kind == AV_ARG && w->expected_reg == 7) {
                        mapped.regs[7] = cst.regs[6]; /* a1 -> RDI */
                        mapped.regs[6] = cst.regs[2]; /* a2 -> RSI */
                        mapped.regs[2] = cst.regs[1]; /* a3 -> RDX */
                    }
                    record_syscall(out, (int32_t)nr_val.val, fl,
                                   vaddr + (uint64_t)pos, vaddr + (uint64_t)utgt, &mapped);
                }
                break;
            }
        }
    }

    return 0;
}

/* =========================================================================
 * TIER 3A: Fast Native Cryptanalysis (`hp_xor_cryptanalyze`, `hp_crypt_decrypt`)
 * ========================================================================= */

#define HP_CRYPT_NONE          0u
#define HP_CRYPT_XOR_1B        1u
#define HP_CRYPT_XOR_MULTIBYTE 2u
#define HP_CRYPT_CBC_XOR       3u
#define HP_CRYPT_ADDITIVE      4u
#define HP_CRYPT_ROTATE        5u
#define HP_CRYPT_LINEAR_ROLL   6u
#define HP_CRYPT_NOT           7u
#define HP_CRYPT_ADD_ROT       8u
#define HP_CRYPT_ADD_ROT_LIN   9u

#define HP_CRYPT_MAGIC_NONE    0u
#define HP_CRYPT_MAGIC_ELF     1u
#define HP_CRYPT_MAGIC_SHEBANG 2u
#define HP_CRYPT_MAGIC_ZIP     3u
#define HP_CRYPT_MAGIC_GZIP    4u
#define HP_CRYPT_MAGIC_WASM    5u
#define HP_CRYPT_MAGIC_PDF     6u
#define HP_CRYPT_MAGIC_PE      7u
#define HP_CRYPT_MAGIC_SCRIPT  8u
#define HP_CRYPT_MAGIC_TEXT    9u

#define HP_MAX_CRYPT_CANDS 8u

typedef struct {
    uint32_t method;
    uint32_t magic_type;
    uint32_t key_len;
    uint32_t param;
    uint8_t  key[64];
    double   score;
    double   printable_ratio;
    double   ioc;
    uint32_t keyword_hits;
} HpCryptCandidate;

typedef struct {
    uint32_t         count;
    HpCryptCandidate cands[HP_MAX_CRYPT_CANDS];
} HpCryptResult;

/* Unigram score table for ASCII English + POSIX/Python/JS code */
static double g_ascii_weight[256];
static volatile int g_ascii_w_ready = 0;

static void init_ascii_weights(void) {
    if (g_ascii_w_ready) return;
    for (int i = 0; i < 256; i++) {
        g_ascii_weight[i] = -6.0; /* high bytes & control chars heavily penalized */
    }
    g_ascii_weight['\n'] = 2.2;
    g_ascii_weight['\r'] = 0.8;
    g_ascii_weight['\t'] = 1.6;
    g_ascii_weight[' ']  = 3.4;

    /* Common English / code letters */
    static const char *top_letters = "etaoinshrdlcumwfgypbvkjxqz";
    static const double top_scores[26] = {
        3.2, 2.9, 2.7, 2.6, 2.6, 2.5, 2.4, 2.2, 2.3, 2.1,
        2.0, 2.1, 1.9, 1.9, 1.6, 1.7, 1.6, 1.8, 1.5, 1.4,
        1.3, 1.2, 0.8, 0.9, 0.7, 0.8
    };
    for (int i = 0; i < 26; i++) {
        uint8_t lc = (uint8_t)top_letters[i];
        uint8_t uc = (uint8_t)(lc - 'a' + 'A');
        g_ascii_weight[lc] = top_scores[i];
        g_ascii_weight[uc] = top_scores[i] * 0.72;
    }
    for (int d = '0'; d <= '9'; d++) {
        g_ascii_weight[d] = 1.3;
    }
    /* Common code punctuation */
    const char *common_punct = ".,:/_-()[]{}=;'\"$<>!+*#\\";
    for (const char *p = common_punct; *p; p++) {
        g_ascii_weight[(uint8_t)*p] = 1.1;
    }
    /* Uncommon ASCII punctuation */
    for (int c = 0x21; c <= 0x7E; c++) {
        if (g_ascii_weight[c] < 0.0) {
            g_ascii_weight[c] = 0.15;
        }
    }
    g_ascii_w_ready = 1;
}

/* Case-insensitive substring search (small haystack <= 16 KiB) */
static int contains_ci(const uint8_t *buf, size_t len, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0u || len < nlen) return 0;
    for (size_t i = 0; i + nlen <= len; i++) {
        size_t j = 0;
        for (; j < nlen; j++) {
            uint8_t a = buf[i + j];
            uint8_t b = (uint8_t)needle[j];
            if (a >= 'A' && a <= 'Z') a = (uint8_t)(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z') b = (uint8_t)(b - 'A' + 'a');
            if (a != b) break;
        }
        if (j == nlen) return 1;
    }
    return 0;
}

static uint32_t count_script_keywords(const uint8_t *buf, size_t len) {
    static const char *const kws[] = {
        "#!/", "/bin/sh", "/bin/bash", "python", "import ", "eval(", "exec(",
        "socket", "connect(", "curl ", "wget ", "base64", "chmod ", "/etc/shadow",
        "/etc/passwd", "subprocess", "urllib", "system(", "function ", "http://",
        "https://", "memfd", "ptrace", "/dev/tcp", "ld.so.preload", "authorized_keys",
        "crontab", "systemctl", "reverse", "payload", "shell", "popen", "execve"
    };
    uint32_t hits = 0;
    size_t num = sizeof(kws) / sizeof(kws[0]);
    for (size_t i = 0; i < num; i++) {
        if (contains_ci(buf, len, kws[i])) {
            hits++;
        }
    }
    return hits;
}

/* Strict magic verification on decrypted candidate buffer */
static uint32_t check_decrypted_magic(const uint8_t *dec, size_t len) {
    if (len >= 52u && dec[0] == 0x7Fu && dec[1] == 'E' && dec[2] == 'L' && dec[3] == 'F') {
        uint8_t ei_class = dec[4];
        uint8_t ei_data  = dec[5];
        uint8_t ei_ver   = dec[6];
        size_t eh_off = (ei_class == 2u) ? 52u : 40u;
        if ((ei_class == 1u || ei_class == 2u) && (ei_data == 1u || ei_data == 2u) &&
            ei_ver == 1u && eh_off + 2u <= len) {
            uint16_t e_type = (ei_data == 1u) ? read_u16_le(&dec[16])
                                              : (uint16_t)((dec[16] << 8) | dec[17]);
            uint16_t e_ehsize = (ei_data == 1u) ? read_u16_le(&dec[eh_off])
                                                : (uint16_t)((dec[eh_off] << 8) |
                                                             dec[eh_off + 1u]);
            if (e_type >= 1u && e_type <= 4u && (e_ehsize == 64u || e_ehsize == 52u)) {
                return HP_CRYPT_MAGIC_ELF;
            }
        }
    }
    if (len >= 8u && dec[0] == 0x00u && dec[1] == 'a' && dec[2] == 's' && dec[3] == 'm' &&
        dec[4] == 0x01u && dec[5] == 0x00u && dec[6] == 0x00u && dec[7] == 0x00u) {
        return HP_CRYPT_MAGIC_WASM;
    }
    if (len >= 8u && dec[0] == '%' && dec[1] == 'P' && dec[2] == 'D' && dec[3] == 'F' &&
        dec[4] == '-' && (dec[5] == '1' || dec[5] == '2') && dec[6] == '.') {
        return HP_CRYPT_MAGIC_PDF;
    }
    if (len >= 30u && dec[0] == 'P' && dec[1] == 'K' && dec[2] == 0x03u && dec[3] == 0x04u &&
        dec[4] <= 63u && dec[5] == 0u && dec[8] <= 14u && dec[9] == 0u) {
        return HP_CRYPT_MAGIC_ZIP;
    }
    if (len >= 20u && dec[0] == 0x1Fu && dec[1] == 0x8Bu && dec[2] == 0x08u &&
        (dec[3] & 0xE0u) == 0u && (dec[8] == 0u || dec[8] == 2u || dec[8] == 4u)) {
        return HP_CRYPT_MAGIC_GZIP;
    }
    if (len >= 64u && dec[0] == 'M' && dec[1] == 'Z') {
        uint32_t lfanew = read_u32_le(&dec[60]);
        if (lfanew >= 64u && (size_t)lfanew <= len - 4u &&
            dec[lfanew] == 'P' && dec[lfanew + 1u] == 'E' &&
            dec[lfanew + 2u] == 0u && dec[lfanew + 3u] == 0u) {
            return HP_CRYPT_MAGIC_PE;
        }
    }
    if (len >= 12u && dec[0] == '#' && dec[1] == '!' && dec[2] == '/') {
        size_t pr = 0;
        size_t chk = len < 256u ? len : 256u;
        for (size_t i = 0; i < chk; i++) {
            if (is_printable_ascii(dec[i])) pr++;
        }
        if ((double)pr / (double)chk >= 0.85) {
            return HP_CRYPT_MAGIC_SHEBANG;
        }
    }
    return HP_CRYPT_MAGIC_NONE;
}

static void insert_crypt_cand(HpCryptResult *out, const HpCryptCandidate *cand) {
    /* Deduplicate identical method + key + param */
    for (uint32_t i = 0; i < out->count; i++) {
        if (out->cands[i].method == cand->method &&
            out->cands[i].key_len == cand->key_len &&
            out->cands[i].param == cand->param &&
            memcmp(out->cands[i].key, cand->key, cand->key_len) == 0) {
            if (cand->score > out->cands[i].score) {
                out->cands[i] = *cand;
            }
            return;
        }
    }
    if (out->count < HP_MAX_CRYPT_CANDS) {
        out->cands[out->count++] = *cand;
    } else {
        /* Replace lowest score if better */
        uint32_t min_i = 0;
        for (uint32_t i = 1; i < out->count; i++) {
            if (out->cands[i].score < out->cands[min_i].score) {
                min_i = i;
            }
        }
        if (cand->score > out->cands[min_i].score) {
            out->cands[min_i] = *cand;
        }
    }
    /* Insertion sort descending by score */
    for (uint32_t i = 1; i < out->count; i++) {
        HpCryptCandidate tmp = out->cands[i];
        uint32_t j = i;
        while (j > 0u && out->cands[j - 1u].score < tmp.score) {
            out->cands[j] = out->cands[j - 1u];
            j--;
        }
        out->cands[j] = tmp;
    }
}

/* Evaluate a decrypted sample and insert into results if it passes strict coherence gate */
static void evaluate_candidate(const uint8_t *dec, size_t len,
                               uint32_t method, const uint8_t *key, uint32_t key_len,
                               uint32_t param, double ioc, int raw_was_printable,
                               uint32_t raw_kw_hits, HpCryptResult *out) {
    uint32_t magic = check_decrypted_magic(dec, len);
    size_t pr_cnt = 0;
    size_t alpha_cnt = 0;
    double wsum = 0.0;

    for (size_t i = 0; i < len; i++) {
        uint8_t b = dec[i];
        if (is_printable_ascii(b)) pr_cnt++;
        if ((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')) alpha_cnt++;
        wsum += g_ascii_weight[b];
    }

    double pr_ratio = (double)pr_cnt / (double)len;
    double alpha_ratio = (double)alpha_cnt / (double)len;
    double mean_w = wsum / (double)len;

    if (magic != HP_CRYPT_MAGIC_NONE) {
        uint32_t kw = (magic == HP_CRYPT_MAGIC_SHEBANG) ? count_script_keywords(dec, len) : 0u;
        HpCryptCandidate c;
        memset(&c, 0, sizeof(c));
        c.method = method;
        c.magic_type = magic;
        c.key_len = key_len <= 64u ? key_len : 64u;
        c.param = param;
        if (key != NULL && c.key_len > 0u) memcpy(c.key, key, c.key_len);
        c.printable_ratio = pr_ratio;
        c.ioc = ioc;
        c.keyword_hits = kw;
        double kl_pen = (c.key_len > 1u) ? (0.25 * (double)(c.key_len - 1u)) : 0.0;
        double ioc_bonus = (method == HP_CRYPT_XOR_MULTIBYTE) ? (ioc * 150.0) : 0.0;
        c.score = 135.0 + (double)kw * 5.0 + (pr_ratio * 15.0) + ioc_bonus - kl_pen;
        if (magic == HP_CRYPT_MAGIC_ELF || magic == HP_CRYPT_MAGIC_WASM || magic == HP_CRYPT_MAGIC_SHEBANG) {
            c.score += 15.0;
        }
        insert_crypt_cand(out, &c);
        return;
    }

    /* Strict text/script acceptance gate (prevents hallucinated keys on ciphertext) */
    if (pr_ratio < 0.88 || alpha_ratio < 0.30 || mean_w < 1.20) {
        return;
    }
    if (method == HP_CRYPT_XOR_MULTIBYTE && len < (size_t)key_len * 3u) {
        return;
    }

    uint32_t kw = count_script_keywords(dec, len);
    if (raw_was_printable && kw <= raw_kw_hits + 1u) {
        /* Raw input was already readable text; require strong script keyword lift */
        return;
    }
    if (kw == 0u && len < 48u) {
        /* Short blobs without magic or code keywords cannot statistically confirm a key */
        return;
    }
    if (pr_ratio < 0.94 && kw == 0u) {
        return;
    }
    if (mean_w < 1.55 && kw == 0u) {
        return;
    }

    HpCryptCandidate c;
    memset(&c, 0, sizeof(c));
    c.method = method;
    c.magic_type = (kw >= 1u) ? HP_CRYPT_MAGIC_SCRIPT : HP_CRYPT_MAGIC_TEXT;
    c.key_len = key_len <= 64u ? key_len : 64u;
    c.param = param;
    if (key != NULL && c.key_len > 0u) memcpy(c.key, key, c.key_len);
    c.printable_ratio = pr_ratio;
    c.ioc = ioc;
    c.keyword_hits = kw;
    double kl_pen = (c.key_len > 1u) ? (0.35 * (double)(c.key_len - 1u)) : 0.0;
    c.score = 50.0 + (mean_w * 10.0) + (pr_ratio * 15.0) + ((double)kw * 6.0) - kl_pen;
    insert_crypt_cand(out, &c);
}

int hp_crypt_decrypt(const uint8_t *in_buf, size_t len,
                     uint32_t method, const uint8_t *key, uint32_t key_len, uint32_t param,
                     uint8_t *out_buf) {
    if (in_buf == NULL || out_buf == NULL || len == 0u) return -1;

    switch (method) {
        case HP_CRYPT_XOR_1B: {
            if (key == NULL || key_len < 1u) return -1;
            uint8_t k = key[0];
            for (size_t i = 0; i < len; i++) out_buf[i] = (uint8_t)(in_buf[i] ^ k);
            return 0;
        }
        case HP_CRYPT_XOR_MULTIBYTE: {
            if (key == NULL || key_len == 0u || key_len > 64u) return -1;
            for (size_t i = 0; i < len; i++) out_buf[i] = (uint8_t)(in_buf[i] ^ key[i % key_len]);
            return 0;
        }
        case HP_CRYPT_CBC_XOR: {
            uint8_t k = (key != NULL && key_len > 0u) ? key[0] : (uint8_t)(param & 0xFFu);
            out_buf[0] = (uint8_t)(in_buf[0] ^ k);
            for (size_t i = 1; i < len; i++) {
                out_buf[i] = (uint8_t)(in_buf[i] ^ in_buf[i - 1u] ^ k);
            }
            return 0;
        }
        case HP_CRYPT_ADDITIVE: {
            uint8_t k = (key != NULL && key_len > 0u) ? key[0] : (uint8_t)(param & 0xFFu);
            for (size_t i = 0; i < len; i++) out_buf[i] = (uint8_t)((in_buf[i] - k) & 0xFFu);
            return 0;
        }
        case HP_CRYPT_ROTATE: {
            unsigned int r = param & 7u;
            for (size_t i = 0; i < len; i++) out_buf[i] = ror8(in_buf[i], r);
            return 0;
        }
        case HP_CRYPT_NOT: {
            for (size_t i = 0; i < len; i++) out_buf[i] = (uint8_t)(~in_buf[i]);
            return 0;
        }
        case HP_CRYPT_LINEAR_ROLL: {
            uint8_t k0 = (key != NULL && key_len > 0u) ? key[0] : 0u;
            uint8_t step = (uint8_t)(param & 0xFFu);
            for (size_t i = 0; i < len; i++) {
                uint8_t mk = (uint8_t)((k0 + (uint32_t)i * (uint32_t)step) & 0xFFu);
                out_buf[i] = (uint8_t)(in_buf[i] ^ mk);
            }
            return 0;
        }
        case HP_CRYPT_ADD_ROT: {
            uint8_t k = (key != NULL && key_len > 0u) ? key[0] : 0u;
            unsigned int r = param & 7u;
            for (size_t i = 0; i < len; i++) {
                out_buf[i] = (uint8_t)((ror8(in_buf[i], r) - k) & 0xFFu);
            }
            return 0;
        }
        case HP_CRYPT_ADD_ROT_LIN: {
            uint8_t bias = (key != NULL && key_len > 0u) ? key[0] : 0u;
            uint8_t step = (key != NULL && key_len > 1u) ? key[1] : (uint8_t)((param >> 8) & 0xFFu);
            unsigned int r = param & 7u;
            for (size_t i = 0; i < len; i++) {
                uint8_t delta = (uint8_t)((bias + (uint32_t)i * (uint32_t)step) & 0xFFu);
                out_buf[i] = (uint8_t)((ror8(in_buf[i], r) - delta) & 0xFFu);
            }
            return 0;
        }
        default:
            return -1;
    }
}

/* Quick magic prefix check for a 1-byte transform */
static inline int quick_magic_hit(uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3) {
    if (b0 == 0x7Fu && b1 == 'E' && b2 == 'L' && b3 == 'F') return 1;
    if (b0 == '#'   && b1 == '!' && b2 == '/') return 1;
    if (b0 == 'P'   && b1 == 'K' && b2 == 0x03u && b3 == 0x04u) return 1;
    if (b0 == 0x1Fu && b1 == 0x8Bu && b2 == 0x08u) return 1;
    if (b0 == 0x00u && b1 == 'a' && b2 == 's' && b3 == 'm') return 1;
    if (b0 == '%'   && b1 == 'P' && b2 == 'D' && b3 == 'F') return 1;
    if (b0 == 'M'   && b1 == 'Z') return 1;
    return 0;
}

/* Strict bounds-checked check for legitimate printable UTF-8 text (prevents 2/3/4-byte
 * UTF-8 international text such as CJK/Cyrillic/accented Latin from triggering periodic-IoC
 * multi-byte XOR hallucinations). */
static int is_valid_printable_utf8(const uint8_t *buf, size_t len, size_t full_len) {
    if (buf == NULL || len == 0u) return 0;
    size_t i = 0u;
    size_t ok_bytes = 0u;
    size_t multibyte_bytes = 0u;
    while (i < len) {
        uint8_t b = buf[i];
        if (b < 0x80u) {
            if (is_printable_ascii(b)) {
                ok_bytes++;
            } else {
                return 0;
            }
            i++;
        } else if (b >= 0xC2u && b <= 0xDFu) {
            if (i + 1u >= len) {
                if (full_len > len) break;
                return 0;
            }
            uint8_t b1 = buf[i + 1u];
            if ((b1 & 0xC0u) != 0x80u) return 0;
            uint32_t cp = ((uint32_t)(b & 0x1Fu) << 6) | (uint32_t)(b1 & 0x3Fu);
            if (cp >= 0x80u && cp <= 0x9Fu) return 0; /* C1 control */
            ok_bytes += 2u;
            multibyte_bytes += 2u;
            i += 2u;
        } else if (b >= 0xE0u && b <= 0xEFu) {
            if (i + 2u >= len) {
                if (full_len > len) break;
                return 0;
            }
            uint8_t b1 = buf[i + 1u];
            uint8_t b2 = buf[i + 2u];
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) return 0;
            uint32_t cp = ((uint32_t)(b & 0x0Fu) << 12) |
                          ((uint32_t)(b1 & 0x3Fu) << 6) |
                          (uint32_t)(b2 & 0x3Fu);
            if (cp < 0x800u || (cp >= 0xD800u && cp <= 0xDFFFu)) return 0;
            ok_bytes += 3u;
            multibyte_bytes += 3u;
            i += 3u;
        } else if (b >= 0xF0u && b <= 0xF4u) {
            if (i + 3u >= len) {
                if (full_len > len) break;
                return 0;
            }
            uint8_t b1 = buf[i + 1u];
            uint8_t b2 = buf[i + 2u];
            uint8_t b3 = buf[i + 3u];
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) return 0;
            uint32_t cp = ((uint32_t)(b & 0x07u) << 18) |
                          ((uint32_t)(b1 & 0x3Fu) << 12) |
                          ((uint32_t)(b2 & 0x3Fu) << 6) |
                          (uint32_t)(b3 & 0x3Fu);
            if (cp < 0x10000u || cp > 0x10FFFFu) return 0;
            ok_bytes += 4u;
            multibyte_bytes += 4u;
            i += 4u;
        } else {
            return 0;
        }
    }
    return (multibyte_bytes > 0u && (double)ok_bytes / (double)len >= 0.90) ? 1 : 0;
}

int hp_xor_cryptanalyze(const uint8_t *buf, size_t len, HpCryptResult *out) {
    if (out == NULL) return -1;
    memset(out, 0, sizeof(*out));
    if (buf == NULL || len < 16u) return 0;

    init_ascii_weights();

    /* Skip buffers that are already valid plaintext container headers */
    if (check_decrypted_magic(buf, len) != HP_CRYPT_MAGIC_NONE) {
        return 0;
    }

    size_t slen = len < 16384u ? len : 16384u;
    uint8_t *dec = (uint8_t *)malloc(slen);
    if (dec == NULL) return -1;

    uint32_t hist[256];
    memset(hist, 0, sizeof(hist));
    size_t raw_pr = 0;
    for (size_t i = 0; i < slen; i++) {
        hist[buf[i]]++;
        if (is_printable_ascii(buf[i])) raw_pr++;
    }
    int raw_was_printable = ((double)raw_pr / (double)slen >= 0.88) ? 1 : 0;
    if (!raw_was_printable && is_valid_printable_utf8(buf, slen, len)) {
        raw_was_printable = 1;
    }
    uint32_t raw_kw_hits = raw_was_printable ? count_script_keywords(buf, slen) : 0u;

    /* ---------------------------------------------------------------------
     * 1. Single-Byte XOR Exhaustive Sweep (keys 1..255) via O(256) Histogram
     * --------------------------------------------------------------------- */
    double top_w[3] = {-1e9, -1e9, -1e9};
    int    top_k[3] = {-1, -1, -1};

    for (int k = 1; k < 256; k++) {
        uint8_t ku = (uint8_t)k;
        if (quick_magic_hit((uint8_t)(buf[0] ^ ku), (uint8_t)(buf[1] ^ ku),
                            (uint8_t)(buf[2] ^ ku), (uint8_t)(buf[3] ^ ku))) {
            hp_crypt_decrypt(buf, slen, HP_CRYPT_XOR_1B, &ku, 1u, 0u, dec);
            evaluate_candidate(dec, slen, HP_CRYPT_XOR_1B, &ku, 1u, 0u, 0.0,
                               raw_was_printable, raw_kw_hits, out);
        }
        double ws = 0.0;
        for (int b = 0; b < 256; b++) {
            if (hist[b] > 0u) {
                ws += (double)hist[b] * g_ascii_weight[b ^ k];
            }
        }
        double mw = ws / (double)slen;
        if (mw > top_w[2]) {
            top_w[2] = mw;
            top_k[2] = k;
            for (int t = 2; t > 0 && top_w[t] > top_w[t - 1]; t--) {
                double tw = top_w[t]; top_w[t] = top_w[t - 1]; top_w[t - 1] = tw;
                int tk = top_k[t]; top_k[t] = top_k[t - 1]; top_k[t - 1] = tk;
            }
        }
    }
    for (int t = 0; t < 3; t++) {
        if (top_k[t] > 0 && top_w[t] >= 1.0) {
            uint8_t ku = (uint8_t)top_k[t];
            hp_crypt_decrypt(buf, slen, HP_CRYPT_XOR_1B, &ku, 1u, 0u, dec);
            evaluate_candidate(dec, slen, HP_CRYPT_XOR_1B, &ku, 1u, 0u, 0.0,
                               raw_was_printable, raw_kw_hits, out);
        }
    }

    /* ---------------------------------------------------------------------
     * 2. Additive / Caesar Byte Shift: p[i] = (c[i] - k) & 0xff (k=1..255)
     * --------------------------------------------------------------------- */
    double add_top_w[2] = {-1e9, -1e9};
    int    add_top_k[2] = {-1, -1};
    for (int k = 1; k < 256; k++) {
        uint8_t ku = (uint8_t)k;
        if (quick_magic_hit((uint8_t)((buf[0] - ku) & 0xFFu), (uint8_t)((buf[1] - ku) & 0xFFu),
                            (uint8_t)((buf[2] - ku) & 0xFFu), (uint8_t)((buf[3] - ku) & 0xFFu))) {
            hp_crypt_decrypt(buf, slen, HP_CRYPT_ADDITIVE, &ku, 1u, ku, dec);
            evaluate_candidate(dec, slen, HP_CRYPT_ADDITIVE, &ku, 1u, ku, 0.0,
                               raw_was_printable, raw_kw_hits, out);
        }
        double ws = 0.0;
        for (int b = 0; b < 256; b++) {
            if (hist[b] > 0u) {
                ws += (double)hist[b] * g_ascii_weight[(b - k) & 0xFF];
            }
        }
        double mw = ws / (double)slen;
        if (mw > add_top_w[1]) {
            add_top_w[1] = mw;
            add_top_k[1] = k;
            if (add_top_w[1] > add_top_w[0]) {
                double tw = add_top_w[0]; add_top_w[0] = add_top_w[1]; add_top_w[1] = tw;
                int tk = add_top_k[0]; add_top_k[0] = add_top_k[1]; add_top_k[1] = tk;
            }
        }
    }
    for (int t = 0; t < 2; t++) {
        if (add_top_k[t] > 0 && add_top_w[t] >= 1.0) {
            uint8_t ku = (uint8_t)add_top_k[t];
            hp_crypt_decrypt(buf, slen, HP_CRYPT_ADDITIVE, &ku, 1u, ku, dec);
            evaluate_candidate(dec, slen, HP_CRYPT_ADDITIVE, &ku, 1u, ku, 0.0,
                               raw_was_printable, raw_kw_hits, out);
        }
    }

    /* ---------------------------------------------------------------------
     * 3. Bitwise Rotate (ror 1..7), Bitwise NOT, and Combined Add+Rotate
     * --------------------------------------------------------------------- */
    for (unsigned int r = 1u; r <= 7u; r++) {
        hp_crypt_decrypt(buf, slen, HP_CRYPT_ROTATE, NULL, 0u, r, dec);
        evaluate_candidate(dec, slen, HP_CRYPT_ROTATE, NULL, 0u, r, 0.0,
                           raw_was_printable, raw_kw_hits, out);
    }
    hp_crypt_decrypt(buf, slen, HP_CRYPT_NOT, NULL, 0u, 0u, dec);
    evaluate_candidate(dec, slen, HP_CRYPT_NOT, NULL, 0u, 0u, 0.0,
                       raw_was_printable, raw_kw_hits, out);

    /* Combined Add+Rotate: p[i] = (ror8(c[i], r) - k) & 0xff (only if no strong hit yet) */
    if (out->count == 0u) {
        double best_ar_w = -1e9;
        int best_ar_k = -1;
        unsigned int best_ar_r = 0;
        for (unsigned int r = 1u; r <= 7u; r++) {
            for (int k = 1; k < 256; k++) {
                uint8_t ku = (uint8_t)k;
                if (quick_magic_hit((uint8_t)((ror8(buf[0], r) - ku) & 0xFFu),
                                    (uint8_t)((ror8(buf[1], r) - ku) & 0xFFu),
                                    (uint8_t)((ror8(buf[2], r) - ku) & 0xFFu),
                                    (uint8_t)((ror8(buf[3], r) - ku) & 0xFFu))) {
                    hp_crypt_decrypt(buf, slen, HP_CRYPT_ADD_ROT, &ku, 1u, r, dec);
                    evaluate_candidate(dec, slen, HP_CRYPT_ADD_ROT, &ku, 1u, r, 0.0,
                                       raw_was_printable, raw_kw_hits, out);
                }
                double ws = 0.0;
                for (int b = 0; b < 256; b++) {
                    if (hist[b] > 0u) {
                        uint8_t p = (uint8_t)((ror8((uint8_t)b, r) - ku) & 0xFFu);
                        ws += (double)hist[b] * g_ascii_weight[p];
                    }
                }
                double mw = ws / (double)slen;
                if (mw > best_ar_w) {
                    best_ar_w = mw;
                    best_ar_k = k;
                    best_ar_r = r;
                }
            }
        }
        if (best_ar_k > 0 && best_ar_w >= 1.15) {
            uint8_t ku = (uint8_t)best_ar_k;
            hp_crypt_decrypt(buf, slen, HP_CRYPT_ADD_ROT, &ku, 1u, best_ar_r, dec);
            evaluate_candidate(dec, slen, HP_CRYPT_ADD_ROT, &ku, 1u, best_ar_r, 0.0,
                               raw_was_printable, raw_kw_hits, out);
        }
    }

    /* ---------------------------------------------------------------------
     * 3b. Linear Additive + Bit-Rotate Stream:
     *     c[i] = rol8((p[i] + bias + i * step) & 0xff, r)
     *     Decrypt: p[i] = (ror8(c[i], r) - (bias + i * step)) & 0xff
     * --------------------------------------------------------------------- */
    if (slen >= 24u && (out->count == 0u || out->cands[0].score < 100.0)) {
        static const uint8_t magics[4][4] = {
            {'#', '!', '/', 0u},
            {0x7Fu, 'E', 'L', 'F'},
            {'P', 'K', 0x03u, 0x04u},
            {0x1Fu, 0x8Bu, 0x08u, 0u},
        };
        static const size_t magic_lens[4] = {3u, 4u, 4u, 3u};

        /* Fast O(8) exact crib recovery on magic prefixes */
        for (unsigned int r = 0u; r <= 7u; r++) {
            uint8_t r0 = ror8(buf[0], r);
            uint8_t r1 = ror8(buf[1], r);
            uint8_t r2 = ror8(buf[2], r);
            uint8_t r3 = ror8(buf[3], r);
            for (size_t mi = 0; mi < 4u; mi++) {
                uint8_t bias = (uint8_t)((r0 - magics[mi][0]) & 0xFFu);
                uint8_t step = (uint8_t)((r1 - magics[mi][1] - bias) & 0xFFu);
                if (step == 0u) continue;
                uint8_t p2 = (uint8_t)((r2 - (uint8_t)(bias + 2u * step)) & 0xFFu);
                if (p2 != magics[mi][2]) continue;
                if (magic_lens[mi] == 4u) {
                    uint8_t p3 = (uint8_t)((r3 - (uint8_t)(bias + 3u * step)) & 0xFFu);
                    if (p3 != magics[mi][3]) continue;
                }
                uint8_t kp[2] = {bias, step};
                uint32_t prm = r | ((uint32_t)step << 8);
                hp_crypt_decrypt(buf, slen, HP_CRYPT_ADD_ROT_LIN, kp, 2u, prm, dec);
                evaluate_candidate(dec, slen, HP_CRYPT_ADD_ROT_LIN, kp, 2u, prm, 0.0,
                                   raw_was_printable, raw_kw_hits, out);
            }
        }

        /* General ASCII stream recovery via first-difference mode if no hit yet */
        if (out->count == 0u) {
            size_t probe = slen < 1024u ? slen : 1024u;
            for (unsigned int r = 0u; r <= 7u; r++) {
                uint32_t dh[256];
                memset(dh, 0, sizeof(dh));
                uint8_t prev = ror8(buf[0], r);
                for (size_t i = 1u; i < probe; i++) {
                    uint8_t cur = ror8(buf[i], r);
                    dh[(uint8_t)((cur - prev) & 0xFFu)]++;
                    prev = cur;
                }
                /* Find top-3 non-zero diff modes (repeated plaintext bytes => diff == step) */
                uint32_t top_dc[3] = {0, 0, 0};
                int top_st[3] = {-1, -1, -1};
                for (int s = 1; s < 256; s++) {
                    if (dh[s] > top_dc[2]) {
                        top_dc[2] = dh[s];
                        top_st[2] = s;
                        for (int t = 2; t > 0 && top_dc[t] > top_dc[t - 1]; t--) {
                            uint32_t tc = top_dc[t]; top_dc[t] = top_dc[t - 1]; top_dc[t - 1] = tc;
                            int ts = top_st[t]; top_st[t] = top_st[t - 1]; top_st[t - 1] = ts;
                        }
                    }
                }
                for (int t = 0; t < 3; t++) {
                    if (top_st[t] <= 0 || top_dc[t] < 4u) continue;
                    uint8_t step = (uint8_t)top_st[t];
                    uint32_t uh[256];
                    memset(uh, 0, sizeof(uh));
                    for (size_t i = 0; i < probe; i++) {
                        uint8_t u = (uint8_t)((ror8(buf[i], r) - (uint8_t)((i * step) & 0xFFu)) & 0xFFu);
                        uh[u]++;
                    }
                    double best_bw = -1e9;
                    int best_b = -1;
                    for (int b = 0; b < 256; b++) {
                        double ws = 0.0;
                        for (int v = 0; v < 256; v++) {
                            if (uh[v] > 0u) ws += (double)uh[v] * g_ascii_weight[(v - b) & 0xFF];
                        }
                        double mw = ws / (double)probe;
                        if (mw > best_bw) {
                            best_bw = mw;
                            best_b = b;
                        }
                    }
                    if (best_b >= 0 && best_bw >= 1.25) {
                        uint8_t kp[2] = {(uint8_t)best_b, step};
                        uint32_t prm = r | ((uint32_t)step << 8);
                        hp_crypt_decrypt(buf, slen, HP_CRYPT_ADD_ROT_LIN, kp, 2u, prm, dec);
                        evaluate_candidate(dec, slen, HP_CRYPT_ADD_ROT_LIN, kp, 2u, prm, 0.0,
                                           raw_was_printable, raw_kw_hits, out);
                    }
                }
            }
        }
    }

    /* ---------------------------------------------------------------------
     * 4. Rolling / CBC-XOR: p[i] = c[i] ^ c[i-1] ^ k (k = 0..255)
     * --------------------------------------------------------------------- */
    if (slen >= 24u) {
        uint32_t dhist[256];
        memset(dhist, 0, sizeof(dhist));
        for (size_t i = 1; i < slen; i++) {
            dhist[(uint8_t)(buf[i] ^ buf[i - 1u])]++;
        }
        double cbc_best_w = -1e9;
        int cbc_best_k = -1;
        for (int k = 0; k < 256; k++) {
            uint8_t ku = (uint8_t)k;
            uint8_t p0 = (uint8_t)(buf[0] ^ ku);
            uint8_t p1 = (uint8_t)(buf[1] ^ buf[0] ^ ku);
            uint8_t p2 = (uint8_t)(buf[2] ^ buf[1] ^ ku);
            uint8_t p3 = (uint8_t)(buf[3] ^ buf[2] ^ ku);
            if (quick_magic_hit(p0, p1, p2, p3)) {
                hp_crypt_decrypt(buf, slen, HP_CRYPT_CBC_XOR, &ku, 1u, ku, dec);
                evaluate_candidate(dec, slen, HP_CRYPT_CBC_XOR, &ku, 1u, ku, 0.0,
                                   raw_was_printable, raw_kw_hits, out);
            }
            double ws = 0.0;
            for (int b = 0; b < 256; b++) {
                if (dhist[b] > 0u) {
                    ws += (double)dhist[b] * g_ascii_weight[b ^ k];
                }
            }
            double mw = ws / (double)(slen - 1u);
            if (mw > cbc_best_w) {
                cbc_best_w = mw;
                cbc_best_k = k;
            }
        }
        if (cbc_best_k >= 0 && cbc_best_w >= 1.10) {
            uint8_t ku = (uint8_t)cbc_best_k;
            hp_crypt_decrypt(buf, slen, HP_CRYPT_CBC_XOR, &ku, 1u, ku, dec);
            evaluate_candidate(dec, slen, HP_CRYPT_CBC_XOR, &ku, 1u, ku, 0.0,
                               raw_was_printable, raw_kw_hits, out);
        }
    }

    /* ---------------------------------------------------------------------
     * 5. Linear Rolling XOR: p[i] = c[i] ^ ((k0 + i * step) & 0xff)
     * --------------------------------------------------------------------- */
    if (slen >= 24u && (out->count == 0u || out->cands[0].score < 85.0)) {
        static const uint8_t steps[9] = {1u, 2u, 3u, 5u, 7u, 13u, 17u, 31u, 255u};
        size_t probe = slen < 64u ? slen : 64u;
        for (size_t si = 0; si < 9u; si++) {
            uint8_t step = steps[si];
            for (int k0 = 0; k0 < 256; k0++) {
                uint8_t p0 = (uint8_t)(buf[0] ^ (uint8_t)k0);
                uint8_t p1 = (uint8_t)(buf[1] ^ (uint8_t)((k0 + step) & 0xFF));
                uint8_t p2 = (uint8_t)(buf[2] ^ (uint8_t)((k0 + 2 * step) & 0xFF));
                uint8_t p3 = (uint8_t)(buf[3] ^ (uint8_t)((k0 + 3 * step) & 0xFF));
                int mhit = quick_magic_hit(p0, p1, p2, p3);
                if (!mhit) {
                    size_t bad = 0;
                    for (size_t i = 0; i < probe; i++) {
                        uint8_t p = (uint8_t)(buf[i] ^ (uint8_t)((k0 + (int)(i * step)) & 0xFF));
                        if (!is_printable_ascii(p)) {
                            bad++;
                            if (bad > 6u) break;
                        }
                    }
                    if (bad > 6u) continue;
                }
                uint8_t ku = (uint8_t)k0;
                hp_crypt_decrypt(buf, slen, HP_CRYPT_LINEAR_ROLL, &ku, 1u, step, dec);
                evaluate_candidate(dec, slen, HP_CRYPT_LINEAR_ROLL, &ku, 1u, step, 0.0,
                                   raw_was_printable, raw_kw_hits, out);
            }
        }
    }

    /* ---------------------------------------------------------------------
     * 6. Multi-Byte Repeating XOR (keylen 2..64) via Normalized IoC
     *    (Skipped if a simpler 1-byte/CBC/rolling cipher already matched cleanly)
     * --------------------------------------------------------------------- */
    double ioc1 = 0.0;
    if (slen > 1u) {
        double num1 = 0.0;
        for (int b = 0; b < 256; b++) {
            if (hist[b] > 1u) num1 += (double)hist[b] * (double)(hist[b] - 1u);
        }
        ioc1 = num1 / ((double)slen * (double)(slen - 1u));
    }

    if (slen >= 32u && !(out->count > 0u && out->cands[0].score >= 100.0)) {
        size_t max_klen = slen / 3u;
        if (max_klen > 64u) max_klen = 64u;

        double ioc_vals[65];
        memset(ioc_vals, 0, sizeof(ioc_vals));

        for (size_t klen = 2u; klen <= max_klen; klen++) {
            double ioc_sum = 0.0;
            for (size_t r = 0; r < klen; r++) {
                uint32_t ch[256];
                memset(ch, 0, sizeof(ch));
                size_t nr = 0;
                for (size_t i = r; i < slen; i += klen) {
                    ch[buf[i]]++;
                    nr++;
                }
                if (nr > 1u) {
                    double num = 0.0;
                    for (int b = 0; b < 256; b++) {
                        if (ch[b] > 1u) num += (double)ch[b] * (double)(ch[b] - 1u);
                    }
                    ioc_sum += num / ((double)nr * (double)(nr - 1u));
                }
            }
            ioc_vals[klen] = ioc_sum / (double)klen;
        }

        /* Select top candidate key lengths with IoC > 0.015, preferring fundamental divisors */
        size_t cand_lens[8];
        double cand_iocs[8];
        uint32_t cand_cnt = 0;

        for (size_t klen = 2u; klen <= max_klen; klen++) {
            if (ioc_vals[klen] < 0.015) continue;
            if (ioc1 >= 0.028 && ioc1 >= ioc_vals[klen] * 0.80) continue;

            /* Check if a proper divisor already has >= 78% of this IoC (harmonic suppression) */
            int is_harmonic = 0;
            for (size_t d = 2u; d * 2u <= klen; d++) {
                if (klen % d == 0u && ioc_vals[d] >= ioc_vals[klen] * 0.78 && ioc_vals[d] >= 0.018) {
                    is_harmonic = 1;
                    break;
                }
            }
            if (is_harmonic) continue;

            /* Insert into top-8 list sorted descending by IoC */
            if (cand_cnt < 8u) {
                cand_lens[cand_cnt] = klen;
                cand_iocs[cand_cnt] = ioc_vals[klen];
                cand_cnt++;
            } else if (ioc_vals[klen] > cand_iocs[7]) {
                cand_lens[7] = klen;
                cand_iocs[7] = ioc_vals[klen];
            }
            for (uint32_t j = cand_cnt - 1u; j > 0u && cand_iocs[j] > cand_iocs[j - 1u]; j--) {
                double ti = cand_iocs[j]; cand_iocs[j] = cand_iocs[j - 1u]; cand_iocs[j - 1u] = ti;
                size_t tl = cand_lens[j]; cand_lens[j] = cand_lens[j - 1u]; cand_lens[j - 1u] = tl;
            }
        }

        /* Solve each candidate key length under Hypothesis A (ASCII) & Hypothesis B (ELF null-mode) */
        for (uint32_t ci = 0; ci < cand_cnt; ci++) {
            size_t klen = cand_lens[ci];
            uint8_t key_ascii[64];
            uint8_t key_elf[64];
            int all_same_a = 1;
            int all_zero_a = 1;

            for (size_t r = 0; r < klen; r++) {
                uint32_t ch[256];
                memset(ch, 0, sizeof(ch));
                uint32_t max_c = 0;
                uint8_t mode_b = 0;
                for (size_t i = r; i < slen; i += klen) {
                    uint8_t bv = buf[i];
                    ch[bv]++;
                    if (ch[bv] > max_c) {
                        max_c = ch[bv];
                        mode_b = bv;
                    }
                }
                key_elf[r] = mode_b; /* Mode byte corresponds to plaintext 0x00 in ELF */

                double best_col_w = -1e18;
                uint8_t best_kb = 0;
                for (int k = 0; k < 256; k++) {
                    double ws = 0.0;
                    for (int b = 0; b < 256; b++) {
                        if (ch[b] > 0u) {
                            ws += (double)ch[b] * g_ascii_weight[b ^ k];
                        }
                    }
                    if (ws > best_col_w) {
                        best_col_w = ws;
                        best_kb = (uint8_t)k;
                    }
                }
                key_ascii[r] = best_kb;
                if (best_kb != 0u) all_zero_a = 0;
                if (r > 0u && best_kb != key_ascii[0]) all_same_a = 0;
            }

            /* Hypothesis A: ASCII / Script text */
            if (!all_zero_a && !all_same_a) {
                hp_crypt_decrypt(buf, slen, HP_CRYPT_XOR_MULTIBYTE, key_ascii, (uint32_t)klen, 0u, dec);
                evaluate_candidate(dec, slen, HP_CRYPT_XOR_MULTIBYTE, key_ascii, (uint32_t)klen, 0u,
                                   cand_iocs[ci], raw_was_printable, raw_kw_hits, out);
            }

            /* Hypothesis B: ELF binary (mode byte = 0x00, cross-checked with \x7fELF header crib) */
            if (slen >= 64u) {
                /* First test pure null-mode key */
                int all_zero_e = 1, all_same_e = 1;
                for (size_t r = 0; r < klen; r++) {
                    if (key_elf[r] != 0u) all_zero_e = 0;
                    if (r > 0u && key_elf[r] != key_elf[0]) all_same_e = 0;
                }
                if (!all_zero_e && !all_same_e) {
                    hp_crypt_decrypt(buf, slen, HP_CRYPT_XOR_MULTIBYTE, key_elf, (uint32_t)klen, 0u, dec);
                    if (check_decrypted_magic(dec, slen) == HP_CRYPT_MAGIC_ELF) {
                        evaluate_candidate(dec, slen, HP_CRYPT_XOR_MULTIBYTE, key_elf, (uint32_t)klen, 0u,
                                           cand_iocs[ci], raw_was_printable, raw_kw_hits, out);
                    } else {
                        /* Refine key_elf[0..min(klen,16)-1] using ELF64 standard header crib
                         * ONLY if mode bytes agree on at least half of columns! */
                        static const uint8_t elf64_crib[16] = {
                            0x7Fu, 'E', 'L', 'F', 2u, 1u, 1u, 0u,
                            0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u
                        };
                        uint8_t key_crib[64];
                        memcpy(key_crib, key_elf, klen);
                        size_t crib_lim = klen < 16u ? klen : 16u;
                        size_t agree = 0;
                        for (size_t r = 0; r < crib_lim; r++) {
                            uint8_t ck = (uint8_t)(buf[r] ^ elf64_crib[r]);
                            if (r >= 7u && ck == key_elf[r]) agree++;
                            key_crib[r] = ck;
                        }
                        if (klen <= 7u || agree >= (crib_lim > 7u ? (crib_lim - 7u) / 2u : 0u)) {
                            hp_crypt_decrypt(buf, slen, HP_CRYPT_XOR_MULTIBYTE, key_crib, (uint32_t)klen, 0u, dec);
                            if (check_decrypted_magic(dec, slen) == HP_CRYPT_MAGIC_ELF) {
                                /* Verify high null-byte density typical of real ELF binaries */
                                size_t nulls = 0;
                                for (size_t i = 0; i < slen; i++) {
                                    if (dec[i] == 0u) nulls++;
                                }
                                if ((double)nulls / (double)slen >= 0.15) {
                                    evaluate_candidate(dec, slen, HP_CRYPT_XOR_MULTIBYTE, key_crib,
                                                       (uint32_t)klen, 0u, cand_iocs[ci],
                                                       raw_was_printable, raw_kw_hits, out);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /* ---------------------------------------------------------------------
     * 7. Known-Plaintext Binary Header Cribs for Low-IoC / High-Entropy
     *    Multi-Byte XOR (e.g. 12B XOR hiding packed/high-entropy ELF64 or
     *    2..8B XOR hiding GZIP-compressed payload where IoC is flat!)
     * --------------------------------------------------------------------- */
    if (slen >= 64u && (out->count == 0u || out->cands[0].score < 120.0)) {
        static const uint8_t elf64_ident[16] = {
            0x7Fu, 'E', 'L', 'F', 2u, 1u, 1u, 0u,
            0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u
        };
        for (size_t klen = 2u; klen <= 16u; klen++) {
            uint8_t kcand[16];
            int all_zero = 1, all_same = 1;
            for (size_t r = 0; r < klen; r++) {
                kcand[r] = (uint8_t)(buf[r] ^ elf64_ident[r]);
                if (kcand[r] != 0u) all_zero = 0;
                if (r > 0u && kcand[r] != kcand[0]) all_same = 0;
            }
            if (all_zero || all_same) continue;
            int ident_ok = 1;
            for (size_t i = klen; i < 16u; i++) {
                if ((uint8_t)(buf[i] ^ kcand[i % klen]) != elf64_ident[i]) {
                    ident_ok = 0;
                    break;
                }
            }
            if (!ident_ok) continue;

            uint8_t eh[64];
            for (size_t i = 0; i < 64u; i++) {
                eh[i] = (uint8_t)(buf[i] ^ kcand[i % klen]);
            }
            uint16_t e_type      = read_u16_le(&eh[16]);
            uint16_t e_machine   = read_u16_le(&eh[18]);
            uint32_t e_version   = read_u32_le(&eh[20]);
            uint64_t e_phoff     = read_u64_le(&eh[32]);
            uint16_t e_ehsize    = read_u16_le(&eh[52]);
            uint16_t e_phentsize = read_u16_le(&eh[54]);
            uint16_t e_phnum     = read_u16_le(&eh[56]);
            uint16_t e_shentsize = read_u16_le(&eh[58]);

            int mach_ok = (e_machine == 62u || e_machine == 3u || e_machine == 183u ||
                           e_machine == 40u || e_machine == 243u || e_machine == 247u);
            if (e_type >= 1u && e_type <= 4u && mach_ok && e_version == 1u &&
                e_ehsize == 64u && (e_phentsize == 0u || e_phentsize == 56u) &&
                (e_phoff == 0u || e_phoff == 64u) && e_phnum <= 64u &&
                (e_shentsize == 0u || e_shentsize == 64u)) {
                hp_crypt_decrypt(buf, slen, HP_CRYPT_XOR_MULTIBYTE, kcand, (uint32_t)klen, 0u, dec);
                evaluate_candidate(dec, slen, HP_CRYPT_XOR_MULTIBYTE, kcand, (uint32_t)klen, 0u,
                                   0.05, raw_was_printable, raw_kw_hits, out);
            }
        }
    }

    if (slen >= 32u && (out->count == 0u || out->cands[0].score < 120.0)) {
        /* GZIP (mtime=0) known-plaintext header crib for keylen 2..8 */
        static const uint8_t gz_hdr[8] = {0x1Fu, 0x8Bu, 0x08u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u};
        for (size_t klen = 2u; klen <= 8u; klen++) {
            uint8_t kcand[8];
            int all_zero = 1, all_same = 1;
            for (size_t r = 0; r < klen; r++) {
                kcand[r] = (uint8_t)(buf[r] ^ gz_hdr[r]);
                if (kcand[r] != 0u) all_zero = 0;
                if (r > 0u && kcand[r] != kcand[0]) all_same = 0;
            }
            if (all_zero || all_same) continue;
            int hdr_ok = 1;
            for (size_t i = klen; i < 8u; i++) {
                if ((uint8_t)(buf[i] ^ kcand[i % klen]) != gz_hdr[i]) {
                    hdr_ok = 0;
                    break;
                }
            }
            if (!hdr_ok) continue;
            uint8_t xfl = (uint8_t)(buf[8] ^ kcand[8u % klen]);
            uint8_t osb = (uint8_t)(buf[9] ^ kcand[9u % klen]);
            uint8_t b10 = (uint8_t)(buf[10] ^ kcand[10u % klen]);
            uint8_t btype = (uint8_t)((b10 >> 1) & 3u);
            if ((xfl == 0u || xfl == 2u || xfl == 4u) &&
                (osb == 0u || osb == 3u || osb == 255u) &&
                (btype == 1u || btype == 2u)) {
                hp_crypt_decrypt(buf, slen, HP_CRYPT_XOR_MULTIBYTE, kcand, (uint32_t)klen, 0u, dec);
                evaluate_candidate(dec, slen, HP_CRYPT_XOR_MULTIBYTE, kcand, (uint32_t)klen, 0u,
                                   0.02, raw_was_printable, raw_kw_hits, out);
            }
        }
    }

    free(dec);
    return 0;
}

/* =========================================================================
 * TIER 0: Compact Native C11 Offline dpkg Provenance Index
 * =========================================================================
 * Replaces ~180 MiB Python dict overhead with a ~18 MiB sorted flat array
 * indexed by a 128-bit dual hash of canonical relative path.
 */

typedef struct {
    uint64_t h1;
    uint64_t h2;
    uint8_t  md5[16];
    uint32_t pkg_id;
    uint8_t  has_md5;
    uint8_t  _pad[3];
} HpDpkgRec;

typedef struct {
    uint64_t orig_h1;
    uint64_t orig_h2;
    uint64_t dest_h1;
    uint64_t dest_h2;
} HpDpkgDiv;

typedef struct {
    HpDpkgRec *recs;
    size_t     count;
    size_t     cap;
    HpDpkgDiv *divs;
    size_t     div_count;
    size_t     div_cap;
    int        usrmerge;
    uint32_t   md5_count;
    uint32_t   owner_count;
} HpDpkgIndex;

static void hp_hash128_path(const char *s, size_t len, uint64_t *out1, uint64_t *out2) {
    uint64_t h1 = 14695981039346656037ULL;
    uint64_t h2 = 0x9E3779B97F4A7C15ULL;
    for (size_t i = 0; i < len; i++) {
        uint8_t c = (uint8_t)s[i];
        h1 ^= (uint64_t)c;
        h1 *= 1099511628211ULL;
        h2 = (h2 ^ ((uint64_t)c + 0x517CC1B727220A95ULL)) * 0xBF58476D1CE4E5B9ULL;
        h2 ^= (h2 >> 31);
    }
    h1 ^= (h1 >> 33);
    h1 *= 0xFF51AFD7ED558CCDULL;
    h1 ^= (h1 >> 33);
    h2 ^= (h2 >> 29);
    h2 *= 0x94D049BB133111EBULL;
    h2 ^= (h2 >> 31);
    *out1 = h1;
    *out2 = h2;
}

static size_t hp_canon_rel_path(const char *in, size_t in_len, int usrmerge, char *out, size_t out_cap) {
    if (out == NULL || out_cap == 0u) return 0u;
    size_t i = 0;
    while (i < in_len && in[i] == '/') i++;
    size_t o = 0;
    int prev_slash = 0;
    for (; i < in_len && o + 1u < out_cap; i++) {
        char c = in[i];
        if (c == '/') {
            if (prev_slash) continue;
            prev_slash = 1;
        } else {
            prev_slash = 0;
        }
        out[o++] = c;
    }
    out[o] = '\0';

    if (usrmerge && o + 5u < out_cap) {
        static const char *const shorts[6] = {"bin/", "sbin/", "lib/", "lib64/", "lib32/", "libx32/"};
        static const size_t slens[6] = {4u, 5u, 4u, 6u, 6u, 7u};
        for (int k = 0; k < 6; k++) {
            if (o >= slens[k] && memcmp(out, shorts[k], slens[k]) == 0) {
                memmove(out + 4u, out, o + 1u);
                memcpy(out, "usr/", 4u);
                o += 4u;
                break;
            }
        }
    }
    return o;
}

static int hp_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hp_parse_md5_32(const char *hex, uint8_t out[16]) {
    for (int i = 0; i < 16; i++) {
        int hi = hp_hex_nibble(hex[i * 2]);
        int lo = hp_hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int hp_dpkg_push(HpDpkgIndex *idx, uint64_t h1, uint64_t h2,
                        const uint8_t md5[16], uint32_t pkg_id, uint8_t has_md5) {
    if (idx->count >= idx->cap) {
        size_t ncap = idx->cap ? (idx->cap * 2u) : 16384u;
        HpDpkgRec *nr = (HpDpkgRec *)realloc(idx->recs, ncap * sizeof(HpDpkgRec));
        if (nr == NULL) return -1;
        idx->recs = nr;
        idx->cap = ncap;
    }
    HpDpkgRec *r = &idx->recs[idx->count++];
    r->h1 = h1;
    r->h2 = h2;
    if (has_md5 && md5 != NULL) {
        memcpy(r->md5, md5, 16u);
    } else {
        memset(r->md5, 0, 16u);
    }
    r->pkg_id = pkg_id;
    r->has_md5 = has_md5;
    r->_pad[0] = r->_pad[1] = r->_pad[2] = 0u;
    return 0;
}

static int hp_dpkg_cmp(const void *a, const void *b) {
    const HpDpkgRec *ra = (const HpDpkgRec *)a;
    const HpDpkgRec *rb = (const HpDpkgRec *)b;
    if (ra->h1 < rb->h1) return -1;
    if (ra->h1 > rb->h1) return 1;
    if (ra->h2 < rb->h2) return -1;
    if (ra->h2 > rb->h2) return 1;
    /* Sort has_md5=1 BEFORE has_md5=0 so dedup keeps md5sums record */
    if (ra->has_md5 > rb->has_md5) return -1;
    if (ra->has_md5 < rb->has_md5) return 1;
    return 0;
}

void *hp_dpkg_new(int usrmerge) {
    HpDpkgIndex *idx = (HpDpkgIndex *)calloc(1u, sizeof(HpDpkgIndex));
    if (idx != NULL) {
        idx->usrmerge = usrmerge ? 1 : 0;
    }
    return (void *)idx;
}

void hp_dpkg_free(void *handle) {
    if (handle == NULL) return;
    HpDpkgIndex *idx = (HpDpkgIndex *)handle;
    free(idx->recs);
    free(idx->divs);
    free(idx);
}

int hp_dpkg_add_diversion(void *handle, const char *orig_rel, const char *dest_rel) {
    if (handle == NULL || orig_rel == NULL || dest_rel == NULL) return -1;
    HpDpkgIndex *idx = (HpDpkgIndex *)handle;
    if (idx->div_count >= idx->div_cap) {
        size_t ncap = idx->div_cap ? (idx->div_cap * 2u) : 32u;
        HpDpkgDiv *nd = (HpDpkgDiv *)realloc(idx->divs, ncap * sizeof(HpDpkgDiv));
        if (nd == NULL) return -1;
        idx->divs = nd;
        idx->div_cap = ncap;
    }
    char c1[4096], c2[4096];
    size_t l1 = hp_canon_rel_path(orig_rel, strlen(orig_rel), idx->usrmerge, c1, sizeof(c1));
    size_t l2 = hp_canon_rel_path(dest_rel, strlen(dest_rel), idx->usrmerge, c2, sizeof(c2));
    HpDpkgDiv *d = &idx->divs[idx->div_count++];
    hp_hash128_path(c1, l1, &d->orig_h1, &d->orig_h2);
    hp_hash128_path(c2, l2, &d->dest_h1, &d->dest_h2);
    return 0;
}

static void hp_dpkg_push_with_div(HpDpkgIndex *idx, uint64_t h1, uint64_t h2,
                                  const uint8_t md5[16], uint32_t pkg_id, uint8_t has_md5) {
    hp_dpkg_push(idx, h1, h2, md5, pkg_id, has_md5);
    for (size_t i = 0; i < idx->div_count; i++) {
        if (idx->divs[i].orig_h1 == h1 && idx->divs[i].orig_h2 == h2) {
            hp_dpkg_push(idx, idx->divs[i].dest_h1, idx->divs[i].dest_h2, md5, pkg_id, has_md5);
            break;
        }
    }
}

int hp_dpkg_load_md5sums_file(void *handle, const char *path, uint32_t pkg_id) {
    if (handle == NULL || path == NULL) return -1;
    HpDpkgIndex *idx = (HpDpkgIndex *)handle;
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) return -1;

    char line[4096];
    char canon[4096];
    int cnt = 0;
    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        size_t len = strlen(line);
        while (len > 0u && (line[len - 1u] == '\n' || line[len - 1u] == '\r')) {
            line[--len] = '\0';
        }
        if (len < 35u) continue;
        uint8_t md5[16];
        if (hp_parse_md5_32(line, md5) != 0) continue;
        size_t clen = hp_canon_rel_path(line + 34u, len - 34u, idx->usrmerge, canon, sizeof(canon));
        if (clen == 0u) continue;
        uint64_t h1 = 0, h2 = 0;
        hp_hash128_path(canon, clen, &h1, &h2);
        hp_dpkg_push_with_div(idx, h1, h2, md5, pkg_id, 1u);
        cnt++;
    }
    fclose(fp);
    return cnt;
}

static int hp_is_sys_exec_rel(const char *rel, size_t len) {
    static const char *const prefs[9] = {
        "usr/bin/", "usr/sbin/", "usr/libexec/", "usr/lib/", "usr/lib64/",
        "bin/", "sbin/", "lib/", "lib64/"
    };
    static const size_t plens[9] = {8u, 9u, 12u, 8u, 10u, 4u, 5u, 4u, 6u};
    for (int i = 0; i < 9; i++) {
        if (len > plens[i] && memcmp(rel, prefs[i], plens[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

int hp_dpkg_load_list_file(void *handle, const char *path, uint32_t pkg_id, uint32_t *out_sys_exec_cnt) {
    if (handle == NULL || path == NULL) return -1;
    HpDpkgIndex *idx = (HpDpkgIndex *)handle;
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) return -1;

    char line[4096];
    char canon[4096];
    int cnt = 0;
    uint32_t sys_cnt = 0;
    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        size_t len = strlen(line);
        while (len > 0u && (line[len - 1u] == '\n' || line[len - 1u] == '\r' || line[len - 1u] == ' ')) {
            line[--len] = '\0';
        }
        if (len == 0u || (len == 2u && line[0] == '/' && line[1] == '.')) continue;
        size_t clen = hp_canon_rel_path(line, len, idx->usrmerge, canon, sizeof(canon));
        if (clen == 0u) continue;
        if (hp_is_sys_exec_rel(canon, clen)) {
            sys_cnt++;
        }
        uint64_t h1 = 0, h2 = 0;
        hp_hash128_path(canon, clen, &h1, &h2);
        hp_dpkg_push_with_div(idx, h1, h2, NULL, pkg_id, 0u);
        cnt++;
    }
    fclose(fp);
    if (out_sys_exec_cnt != NULL) *out_sys_exec_cnt = sys_cnt;
    return cnt;
}

int hp_dpkg_finalize(void *handle, uint32_t *out_md5_count, uint32_t *out_owner_count) {
    if (handle == NULL) return -1;
    HpDpkgIndex *idx = (HpDpkgIndex *)handle;
    if (idx->count > 1u) {
        qsort(idx->recs, idx->count, sizeof(HpDpkgRec), hp_dpkg_cmp);
        size_t w = 0;
        for (size_t r = 0; r < idx->count; r++) {
            if (w > 0u && idx->recs[r].h1 == idx->recs[w - 1u].h1 &&
                idx->recs[r].h2 == idx->recs[w - 1u].h2) {
                /* Already kept highest-priority record (has_md5=1 sorts first) */
                continue;
            }
            if (w != r) {
                idx->recs[w] = idx->recs[r];
            }
            w++;
        }
        idx->count = w;
        /* Shrink buffer to exact size to minimize RSS */
        if (w > 0u) {
            HpDpkgRec *shrunk = (HpDpkgRec *)realloc(idx->recs, w * sizeof(HpDpkgRec));
            if (shrunk != NULL) {
                idx->recs = shrunk;
                idx->cap = w;
            }
        }
    }
    uint32_t mcnt = 0;
    for (size_t i = 0; i < idx->count; i++) {
        if (idx->recs[i].has_md5) mcnt++;
    }
    idx->md5_count = mcnt;
    idx->owner_count = (uint32_t)idx->count;
    if (out_md5_count != NULL) *out_md5_count = idx->md5_count;
    if (out_owner_count != NULL) *out_owner_count = idx->owner_count;
    return 0;
}

int hp_dpkg_lookup(void *handle, const char *canon_rel, uint8_t out_md5[16],
                   uint32_t *out_pkg_id, int *out_has_md5) {
    if (handle == NULL || canon_rel == NULL) return 0;
    HpDpkgIndex *idx = (HpDpkgIndex *)handle;
    if (idx->count == 0u) return 0;

    uint64_t h1 = 0, h2 = 0;
    hp_hash128_path(canon_rel, strlen(canon_rel), &h1, &h2);

    size_t lo = 0, hi = idx->count;
    while (lo < hi) {
        size_t mid = lo + ((hi - lo) >> 1);
        const HpDpkgRec *r = &idx->recs[mid];
        if (r->h1 < h1 || (r->h1 == h1 && r->h2 < h2)) {
            lo = mid + 1u;
        } else if (r->h1 > h1 || (r->h1 == h1 && r->h2 > h2)) {
            hi = mid;
        } else {
            if (out_md5 != NULL && r->has_md5) memcpy(out_md5, r->md5, 16u);
            if (out_pkg_id != NULL) *out_pkg_id = r->pkg_id;
            if (out_has_md5 != NULL) *out_has_md5 = (int)r->has_md5;
            return 1;
        }
    }
    return 0;
}
