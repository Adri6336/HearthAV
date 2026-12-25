/*
 * rawscan_fast.c — Native C11 High-Throughput Raw-Disk Forensic Accelerator
 *
 * Part of HearthBoot Zero-Mount Raw Disk Forensics (HearthAV Research Branch 2).
 * Provides:
 *   - IEEE 802.3 CRC32 (table-driven, streaming-capable)
 *   - Fast 256-bin byte histogram & Shannon entropy (zero libm dependency)
 *   - O(N) sliding-window Shannon entropy with max/min/p95/cliff detection
 *   - 64-bit word-accelerated all-zero / non-zero count & contiguous run scanner
 *   - Bootcode (MBR/VBR) inspection (NOP sleds, x86 opcodes, entropy, magic)
 *   - Fast byte-buffer diff counter (FAT1 vs FAT2, Primary vs Backup GPT)
 *   - Fast pattern search
 *
 * Security & Portability Guarantees:
 *   - Pure C11, zero dynamic memory allocation (no malloc/free), zero I/O
 *   - Zero libm dependency (compiles cleanly with:
 *       gcc -O2 -Wall -Wextra -Werror -shared -fPIC rawscan_fast.c -o librawscan.so)
 *   - Strict bounds checking, null-pointer safe, strict-aliasing safe via memcpy
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * Exported Structures (ABI shared with Python ctypes)
 * ------------------------------------------------------------------------- */

typedef struct {
    double   global_entropy;
    double   max_entropy;
    double   min_entropy;
    double   p95_entropy;
    double   max_cliff;
    uint64_t cliff_offset;
    uint64_t high_ent_windows; /* windows with H > 7.2 bits/byte */
    uint64_t total_windows;
    uint64_t nonzero_bytes;
} RawEntropySummary;

/* Pattern flags for RawNonZeroRun.flags and rawscan_inspect_bootcode */
#define RAWSCAN_FLAG_ELF_MAGIC    (1u << 0)
#define RAWSCAN_FLAG_PE_MZ        (1u << 1)
#define RAWSCAN_FLAG_NOP_SLED     (1u << 2)
#define RAWSCAN_FLAG_SHEBANG      (1u << 3)
#define RAWSCAN_FLAG_ASCII_TEXT   (1u << 4)
#define RAWSCAN_FLAG_X86_BOOT_OP  (1u << 5)
#define RAWSCAN_FLAG_HLT_SLED     (1u << 6)
#define RAWSCAN_FLAG_HIGH_ENTROPY (1u << 7)

typedef struct {
    uint64_t offset;
    uint64_t length;
    uint64_t nonzero_count;
    double   entropy;
    uint32_t crc32;
    uint32_t flags;
} RawNonZeroRun;

/* -------------------------------------------------------------------------
 * Self-contained IEEE-754 double log2(x) (no -lm dependency)
 * Accurate to < 1e-14 across all positive finite doubles.
 * ------------------------------------------------------------------------- */

static double fast_log2_pos(double x) {
    if (x <= 0.0) {
        return 0.0;
    }

    uint64_t bits = 0;
    memcpy(&bits, &x, sizeof(bits));

    int64_t exp_biased = (int64_t)((bits >> 52) & 0x7FFu);
    int64_t exp_val = exp_biased - 1023;

    /* Normalize mantissa into [1.0, 2.0) */
    uint64_t mant_bits = (bits & 0x000FFFFFFFFFFFFFULL) | 0x3FF0000000000000ULL;
    double m = 1.0;
    memcpy(&m, &mant_bits, sizeof(m));

    /*
     * Reduce m into [sqrt(0.5), sqrt(2)) to accelerate convergence:
     * if m > sqrt(2), divide by 2 and increment exponent.
     */
    static const double SQRT2 = 1.41421356237309504880;
    if (m > SQRT2) {
        m *= 0.5;
        exp_val += 1;
    }

    /* ln(m) = 2 * (y + y^3/3 + y^5/5 + ...), |y| <= 0.1716 */
    double y  = (m - 1.0) / (m + 1.0);
    double y2 = y * y;
    double term = y;
    double sum = term;

    /* 7 odd terms reach |y|^15/15 < 1e-13 */
    term *= y2; sum += term * (1.0 / 3.0);
    term *= y2; sum += term * (1.0 / 5.0);
    term *= y2; sum += term * (1.0 / 7.0);
    term *= y2; sum += term * (1.0 / 9.0);
    term *= y2; sum += term * (1.0 / 11.0);
    term *= y2; sum += term * (1.0 / 13.0);
    term *= y2; sum += term * (1.0 / 15.0);

    /* log2(e) = 1.44269504088896340736 */
    static const double INV_LN2 = 1.44269504088896340736;
    return (double)exp_val + (2.0 * sum * INV_LN2);
}

/* -------------------------------------------------------------------------
 * IEEE 802.3 CRC32 (Polynomial 0xEDB88320, thread-safe lazy init)
 * ------------------------------------------------------------------------- */

static uint32_t g_crc32_table[256];
static volatile int g_crc32_ready = 0;

static void init_crc32_table(void) {
    if (g_crc32_ready) {
        return;
    }
    for (uint32_t i = 0; i < 256u; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++) {
            if (c & 1u) {
                c = 0xEDB88320u ^ (c >> 1);
            } else {
                c >>= 1;
            }
        }
        g_crc32_table[i] = c;
    }
    g_crc32_ready = 1;
}

uint32_t rawscan_crc32(const uint8_t *data, size_t len, uint32_t init_crc) {
    init_crc32_table();
    if (!data || len == 0) {
        return init_crc;
    }
    uint32_t crc = init_crc ^ 0xFFFFFFFFu;
    size_t i = 0;
    while (i + 4 <= len) {
        crc = g_crc32_table[(crc ^ data[i])     & 0xFFu] ^ (crc >> 8);
        crc = g_crc32_table[(crc ^ data[i + 1]) & 0xFFu] ^ (crc >> 8);
        crc = g_crc32_table[(crc ^ data[i + 2]) & 0xFFu] ^ (crc >> 8);
        crc = g_crc32_table[(crc ^ data[i + 3]) & 0xFFu] ^ (crc >> 8);
        i += 4;
    }
    while (i < len) {
        crc = g_crc32_table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
        i++;
    }
    return crc ^ 0xFFFFFFFFu;
}

/* -------------------------------------------------------------------------
 * Fast Byte Histogram & Shannon Entropy
 * ------------------------------------------------------------------------- */

void rawscan_histogram_add(const uint8_t *data, size_t len, uint64_t hist[256]) {
    if (!data || !hist || len == 0) {
        return;
    }
    size_t i = 0;
    while (i + 4 <= len) {
        hist[data[i]]++;
        hist[data[i + 1]]++;
        hist[data[i + 2]]++;
        hist[data[i + 3]]++;
        i += 4;
    }
    while (i < len) {
        hist[data[i]]++;
        i++;
    }
}

void rawscan_histogram(const uint8_t *data, size_t len, uint64_t hist[256]) {
    if (!hist) {
        return;
    }
    memset(hist, 0, 256u * sizeof(uint64_t));
    rawscan_histogram_add(data, len, hist);
}

double rawscan_entropy_from_hist(const uint64_t hist[256], uint64_t total) {
    if (!hist || total == 0) {
        return 0.0;
    }
    double inv_total = 1.0 / (double)total;
    double h = 0.0;
    for (int i = 0; i < 256; i++) {
        uint64_t c = hist[i];
        if (c > 0) {
            double p = (double)c * inv_total;
            h -= p * fast_log2_pos(p);
        }
    }
    if (h < 0.0) {
        h = 0.0;
    } else if (h > 8.0) {
        h = 8.0;
    }
    return h;
}

double rawscan_shannon_entropy(const uint8_t *data, size_t len) {
    if (!data || len == 0) {
        return 0.0;
    }
    uint64_t hist[256];
    rawscan_histogram(data, len, hist);
    return rawscan_entropy_from_hist(hist, (uint64_t)len);
}

/* -------------------------------------------------------------------------
 * Sliding-Window Shannon Entropy (O(N) incremental + O(1) memory p95)
 * ------------------------------------------------------------------------- */

int rawscan_sliding_entropy(
    const uint8_t     *data,
    size_t             len,
    size_t             window_size,
    size_t             stride,
    RawEntropySummary *out
) {
    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (!data || len == 0) {
        return 0;
    }

    /* Global histogram + nonzero count */
    uint64_t global_hist[256];
    rawscan_histogram(data, len, global_hist);
    out->global_entropy = rawscan_entropy_from_hist(global_hist, (uint64_t)len);
    out->nonzero_bytes  = (uint64_t)len - global_hist[0];

    if (window_size == 0) {
        window_size = 4096;
    }
    if (stride == 0) {
        stride = window_size / 2;
        if (stride == 0) {
            stride = 1;
        }
    }

    if (len <= window_size) {
        out->max_entropy      = out->global_entropy;
        out->min_entropy      = out->global_entropy;
        out->p95_entropy      = out->global_entropy;
        out->max_cliff        = 0.0;
        out->cliff_offset     = 0;
        out->total_windows    = 1;
        out->high_ent_windows = (out->global_entropy > 7.2) ? 1u : 0u;
        return 0;
    }

    /* 801-bin quantized distribution [0.00 .. 8.00] in 0.01 increments for O(1) p95 */
    uint64_t ent_bins[801];
    memset(ent_bins, 0, sizeof(ent_bins));

    uint64_t win_hist[256];
    rawscan_histogram(data, window_size, win_hist);

    double prev_h = 0.0;
    int    have_prev = 0;
    double max_h = -1.0;
    double min_h = 9.0;
    double max_cliff = 0.0;
    uint64_t cliff_off = 0;
    uint64_t high_cnt = 0;
    uint64_t win_cnt = 0;

    size_t pos = 0;
    while (pos <= len && window_size <= len - pos) {
        double h = rawscan_entropy_from_hist(win_hist, (uint64_t)window_size);
        if (h > max_h) max_h = h;
        if (h < min_h) min_h = h;
        if (h > 7.2) high_cnt++;

        int bin = (int)(h * 100.0 + 0.5);
        if (bin < 0) bin = 0;
        if (bin > 800) bin = 800;
        ent_bins[bin]++;

        if (have_prev) {
            double diff = h - prev_h;
            if (diff < 0.0) diff = -diff;
            if (diff > max_cliff) {
                max_cliff = diff;
                cliff_off = (uint64_t)pos;
            }
        }
        prev_h = h;
        have_prev = 1;
        win_cnt++;

        if (stride > len - pos) {
            break;
        }
        size_t next_pos = pos + stride;
        if (window_size > len - next_pos) {
            break;
        }
        if (stride < window_size) {
            /* Incremental histogram slide */
            for (size_t k = 0; k < stride; k++) {
                win_hist[data[pos + k]]--;
                win_hist[data[pos + window_size + k]]++;
            }
        } else {
            rawscan_histogram(data + next_pos, window_size, win_hist);
        }
        pos = next_pos;
    }

    /* Compute p95 from 801-bin distribution */
    uint64_t target_rank = (win_cnt > 0) ? ((win_cnt * 95u + 99u) / 100u) : 0u;
    uint64_t cum = 0;
    double p95 = max_h;
    for (int b = 0; b <= 800; b++) {
        cum += ent_bins[b];
        if (cum >= target_rank) {
            p95 = (double)b / 100.0;
            break;
        }
    }

    out->max_entropy      = (max_h >= 0.0) ? max_h : 0.0;
    out->min_entropy      = (min_h <= 8.0) ? min_h : 0.0;
    out->p95_entropy      = p95;
    out->max_cliff        = max_cliff;
    out->cliff_offset     = cliff_off;
    out->high_ent_windows = high_cnt;
    out->total_windows    = win_cnt;
    return 0;
}

/* -------------------------------------------------------------------------
 * 64-Bit Accelerated Zero / Non-Zero Scanners
 * ------------------------------------------------------------------------- */

int rawscan_is_all_zero(const uint8_t *data, size_t len) {
    if (!data || len == 0) {
        return 1;
    }
    size_t i = 0;
    uint64_t w0 = 0, w1 = 0, w2 = 0, w3 = 0;
    while (i + 32 <= len) {
        memcpy(&w0, data + i,      8);
        memcpy(&w1, data + i + 8,  8);
        memcpy(&w2, data + i + 16, 8);
        memcpy(&w3, data + i + 24, 8);
        if ((w0 | w1 | w2 | w3) != 0ULL) {
            return 0;
        }
        i += 32;
    }
    while (i + 8 <= len) {
        memcpy(&w0, data + i, 8);
        if (w0 != 0ULL) {
            return 0;
        }
        i += 8;
    }
    while (i < len) {
        if (data[i] != 0u) {
            return 0;
        }
        i++;
    }
    return 1;
}

uint64_t rawscan_count_nonzero(const uint8_t *data, size_t len) {
    if (!data || len == 0) {
        return 0;
    }
    uint64_t count = 0;
    size_t i = 0;
    uint64_t w = 0;
    while (i + 8 <= len) {
        memcpy(&w, data + i, 8);
        if (w != 0ULL) {
            for (size_t k = 0; k < 8; k++) {
                count += (data[i + k] != 0u) ? 1u : 0u;
            }
        }
        i += 8;
    }
    while (i < len) {
        count += (data[i] != 0u) ? 1u : 0u;
        i++;
    }
    return count;
}

/* -------------------------------------------------------------------------
 * Pattern & Bootcode Inspection
 * ------------------------------------------------------------------------- */

static uint32_t inspect_buffer_flags(
    const uint8_t *data,
    size_t         len,
    uint64_t      *out_max_nop_run,
    uint64_t      *out_printable
) {
    uint32_t flags = 0;
    uint64_t nop_run = 0;
    uint64_t max_nop = 0;
    uint64_t hlt_run = 0;
    uint64_t printable = 0;
    int      has_x86_op = 0;

    for (size_t i = 0; i < len; i++) {
        uint8_t b = data[i];
        if (b == 0x90u) {
            nop_run++;
            if (nop_run > max_nop) max_nop = nop_run;
        } else {
            nop_run = 0;
        }
        if (b == 0xF4u) {
            hlt_run++;
            if (hlt_run >= 4u) {
                flags |= RAWSCAN_FLAG_HLT_SLED;
            }
        } else {
            hlt_run = 0;
        }
        if ((b >= 0x20u && b <= 0x7Eu) || b == '\n' || b == '\r' || b == '\t') {
            printable++;
        }
        if (i + 4 <= len && b == 0x7Fu && data[i + 1] == 'E' && data[i + 2] == 'L' && data[i + 3] == 'F') {
            flags |= RAWSCAN_FLAG_ELF_MAGIC;
        }
        if (i + 2 <= len && b == 'M' && data[i + 1] == 'Z') {
            flags |= RAWSCAN_FLAG_PE_MZ;
        }
        if (i + 2 <= len && b == '#' && data[i + 1] == '!') {
            flags |= RAWSCAN_FLAG_SHEBANG;
        }
        /* Common real-mode x86 boot opcodes: cli(FA)+xor/mov, int 13h(CD 13), int 10h(CD 10), far jmp(EA), near jmp(E9/EB) */
        if (i + 1 < len && b == 0xCDu && (data[i + 1] == 0x13u || data[i + 1] == 0x10u || data[i + 1] == 0x16u || data[i + 1] == 0x19u)) {
            has_x86_op = 1;
        }
        if (b == 0xFAu || b == 0xF4u) {
            has_x86_op = 1;
        }
    }

    if (max_nop >= 8u) {
        flags |= RAWSCAN_FLAG_NOP_SLED;
    }
    if (has_x86_op) {
        flags |= RAWSCAN_FLAG_X86_BOOT_OP;
    }
    if (len > 0 && (printable * 100u) / (uint64_t)len >= 70u) {
        flags |= RAWSCAN_FLAG_ASCII_TEXT;
    }
    if (out_max_nop_run) {
        *out_max_nop_run = max_nop;
    }
    if (out_printable) {
        *out_printable = printable;
    }
    return flags;
}

uint32_t rawscan_inspect_bootcode(
    const uint8_t *data,
    size_t         len,
    double        *out_entropy,
    uint64_t      *out_nonzero,
    uint64_t      *out_max_nop_run
) {
    if (!data || len == 0) {
        if (out_entropy)     *out_entropy = 0.0;
        if (out_nonzero)     *out_nonzero = 0;
        if (out_max_nop_run) *out_max_nop_run = 0;
        return 0;
    }

    uint64_t hist[256];
    rawscan_histogram(data, len, hist);
    uint64_t nonzero = (uint64_t)len - hist[0];
    double ent = rawscan_entropy_from_hist(hist, (uint64_t)len);

    uint64_t max_nop = 0;
    uint32_t flags = inspect_buffer_flags(data, len, &max_nop, NULL);
    if (ent > 6.5) {
        flags |= RAWSCAN_FLAG_HIGH_ENTROPY;
    }

    if (out_entropy)     *out_entropy = ent;
    if (out_nonzero)     *out_nonzero = nonzero;
    if (out_max_nop_run) *out_max_nop_run = max_nop;
    return flags;
}

/* -------------------------------------------------------------------------
 * Contiguous Non-Zero Block Run Scanner (Gaps / Unallocated / Slack)
 * ------------------------------------------------------------------------- */

size_t rawscan_find_nonzero_runs(
    const uint8_t *data,
    size_t         len,
    size_t         block_size,
    size_t         merge_gap_blocks,
    RawNonZeroRun *runs,
    size_t         max_runs,
    uint64_t      *total_nonzero_bytes
) {
    if (total_nonzero_bytes) {
        *total_nonzero_bytes = 0;
    }
    if (!data || len == 0) {
        return 0;
    }
    if (block_size == 0) {
        block_size = 512;
    }

    size_t num_runs = 0;
    int    in_run = 0;
    size_t run_start = 0;
    size_t run_last_nz_end = 0;
    size_t zero_streak = 0;
    uint64_t total_nz = 0;

    size_t pos = 0;
    while (pos < len) {
        size_t chunk = len - pos;
        if (chunk > block_size) {
            chunk = block_size;
        }
        int is_zero = rawscan_is_all_zero(data + pos, chunk);
        if (!is_zero) {
            if (!in_run) {
                in_run = 1;
                run_start = pos;
            }
            run_last_nz_end = pos + chunk;
            zero_streak = 0;
        } else if (in_run) {
            zero_streak++;
            if (zero_streak > merge_gap_blocks) {
                /* Emit completed run [run_start, run_last_nz_end) */
                size_t rlen = run_last_nz_end - run_start;
                uint64_t nz = rawscan_count_nonzero(data + run_start, rlen);
                total_nz += nz;
                if (runs && num_runs < max_runs) {
                    double ent = rawscan_shannon_entropy(data + run_start, rlen);
                    uint32_t flg = inspect_buffer_flags(data + run_start, rlen, NULL, NULL);
                    if (ent > 7.0) {
                        flg |= RAWSCAN_FLAG_HIGH_ENTROPY;
                    }
                    runs[num_runs].offset        = (uint64_t)run_start;
                    runs[num_runs].length        = (uint64_t)rlen;
                    runs[num_runs].nonzero_count = nz;
                    runs[num_runs].entropy       = ent;
                    runs[num_runs].crc32         = rawscan_crc32(data + run_start, rlen, 0u);
                    runs[num_runs].flags         = flg;
                    num_runs++;
                }
                in_run = 0;
                zero_streak = 0;
            }
        }
        pos += chunk;
    }

    if (in_run) {
        size_t rlen = run_last_nz_end - run_start;
        uint64_t nz = rawscan_count_nonzero(data + run_start, rlen);
        total_nz += nz;
        if (runs && num_runs < max_runs) {
            double ent = rawscan_shannon_entropy(data + run_start, rlen);
            uint32_t flg = inspect_buffer_flags(data + run_start, rlen, NULL, NULL);
            if (ent > 7.0) {
                flg |= RAWSCAN_FLAG_HIGH_ENTROPY;
            }
            runs[num_runs].offset        = (uint64_t)run_start;
            runs[num_runs].length        = (uint64_t)rlen;
            runs[num_runs].nonzero_count = nz;
            runs[num_runs].entropy       = ent;
            runs[num_runs].crc32         = rawscan_crc32(data + run_start, rlen, 0u);
            runs[num_runs].flags         = flg;
            num_runs++;
        }
    }

    if (total_nonzero_bytes) {
        *total_nonzero_bytes = total_nz;
    }
    return num_runs;
}

/* -------------------------------------------------------------------------
 * Fast Memory Diff Counter (FAT1 vs FAT2, Primary vs Backup GPT)
 * ------------------------------------------------------------------------- */

size_t rawscan_mem_diff_count(
    const uint8_t *a,
    const uint8_t *b,
    size_t         len,
    uint64_t      *first_diff_offset
) {
    if (first_diff_offset) {
        *first_diff_offset = UINT64_MAX;
    }
    if (!a || !b || len == 0) {
        return 0;
    }

    size_t diffs = 0;
    int found_first = 0;
    size_t i = 0;
    uint64_t wa = 0, wb = 0;

    while (i + 8 <= len) {
        memcpy(&wa, a + i, 8);
        memcpy(&wb, b + i, 8);
        if (wa != wb) {
            for (size_t k = 0; k < 8; k++) {
                if (a[i + k] != b[i + k]) {
                    if (!found_first) {
                        found_first = 1;
                        if (first_diff_offset) {
                            *first_diff_offset = (uint64_t)(i + k);
                        }
                    }
                    diffs++;
                }
            }
        }
        i += 8;
    }
    while (i < len) {
        if (a[i] != b[i]) {
            if (!found_first) {
                found_first = 1;
                if (first_diff_offset) {
                    *first_diff_offset = (uint64_t)i;
                }
            }
            diffs++;
        }
        i++;
    }
    return diffs;
}

/* -------------------------------------------------------------------------
 * Fast Pattern Search
 * ------------------------------------------------------------------------- */

int64_t rawscan_find_pattern(
    const uint8_t *haystack,
    size_t         hlen,
    const uint8_t *needle,
    size_t         nlen
) {
    if (!haystack || !needle || nlen == 0 || nlen > hlen) {
        return -1;
    }
    if (nlen == 1) {
        const uint8_t *p = (const uint8_t *)memchr(haystack, needle[0], hlen);
        return p ? (int64_t)(p - haystack) : -1;
    }
    uint8_t first = needle[0];
    uint8_t last  = needle[nlen - 1];
    size_t  limit = hlen - nlen;

    for (size_t i = 0; i <= limit; ) {
        const uint8_t *p = (const uint8_t *)memchr(haystack + i, first, limit - i + 1);
        if (!p) {
            return -1;
        }
        size_t pos = (size_t)(p - haystack);
        if (haystack[pos + nlen - 1] == last && memcmp(haystack + pos, needle, nlen) == 0) {
            return (int64_t)pos;
        }
        i = pos + 1;
    }
    return -1;
}
