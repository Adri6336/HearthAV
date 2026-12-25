#ifndef HS_LEX_CORE_H
#define HS_LEX_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Hard resource budgets (global_resource_budgets in 03_threat_model_and_hypotheses.json) */
#define HS_MAX_INPUT_BYTES          262144U /* 256 KiB */
#define HS_MAX_FINDINGS             128U
#define HS_MAX_TAG_PAYLOAD          256U
#define HS_HORIZONTAL_PAD_THRESHOLD 48U
#define HS_TAB_PAD_THRESHOLD        12U
#define HS_LONG_LINE_THRESHOLD      1024U
#define HS_ZALGO_RUN_THRESHOLD      6U
#define HS_ZALGO_DENSITY_MIN_CHARS  32U
#define HS_ZALGO_DENSITY_PCT        30U
#define HS_BENCH_MAX_ITERS          4096U

/* Bitmask flags reported in hs_scan_result_t.flags */
#define HS_FLAG_TRUNCATED              (UINT64_C(1) << 0)
#define HS_FLAG_BRACKETED_PASTE_BREAK  (UINT64_C(1) << 1)
#define HS_FLAG_ANSI_CSI               (UINT64_C(1) << 2)
#define HS_FLAG_ANSI_CURSOR_ERASE      (UINT64_C(1) << 3)
#define HS_FLAG_ANSI_CONCEAL           (UINT64_C(1) << 4)
#define HS_FLAG_ANSI_OSC               (UINT64_C(1) << 5)
#define HS_FLAG_OSC52_CLIPBOARD        (UINT64_C(1) << 6)
#define HS_FLAG_OSC8_HYPERLINK         (UINT64_C(1) << 7)
#define HS_FLAG_OSC_TITLE              (UINT64_C(1) << 8)
#define HS_FLAG_ANSI_DCS_APC_SOS_PM    (UINT64_C(1) << 9)
#define HS_FLAG_RAW_CR                 (UINT64_C(1) << 10)
#define HS_FLAG_CR_OVERWRITE           (UINT64_C(1) << 11)
#define HS_FLAG_NONSTANDARD_NEWLINE    (UINT64_C(1) << 12)
#define HS_FLAG_EMBEDDED_LF            (UINT64_C(1) << 13)
#define HS_FLAG_TRAILING_LF_ONLY       (UINT64_C(1) << 14)
#define HS_FLAG_BIDI_OVERRIDE          (UINT64_C(1) << 15)
#define HS_FLAG_UNICODE_TAGS           (UINT64_C(1) << 16)
#define HS_FLAG_ZERO_WIDTH             (UINT64_C(1) << 17)
#define HS_FLAG_NUL_BYTE               (UINT64_C(1) << 18)
#define HS_FLAG_C0_CONTROL             (UINT64_C(1) << 19)
#define HS_FLAG_ZALGO_DOS              (UINT64_C(1) << 20)
#define HS_FLAG_HOMOGLYPH_MIXED_SCRIPT (UINT64_C(1) << 21)
#define HS_FLAG_HORIZONTAL_PADDING     (UINT64_C(1) << 22)
#define HS_FLAG_LONG_LINE              (UINT64_C(1) << 23)
#define HS_FLAG_INVALID_UTF8           (UINT64_C(1) << 24)
#define HS_FLAG_FINDINGS_OVERFLOW      (UINT64_C(1) << 25)

/* Finding kind enum */
typedef enum hs_finding_kind {
    HS_FIND_NONE = 0,
    HS_FIND_BRACKETED_PASTE_BREAK = 1,
    HS_FIND_ANSI_CSI = 2,
    HS_FIND_ANSI_CURSOR_ERASE = 3,
    HS_FIND_ANSI_CONCEAL = 4,
    HS_FIND_ANSI_OSC = 5,
    HS_FIND_OSC52_CLIPBOARD = 6,
    HS_FIND_OSC8_HYPERLINK = 7,
    HS_FIND_OSC_TITLE = 8,
    HS_FIND_ANSI_DCS_APC_SOS_PM = 9,
    HS_FIND_RAW_CR = 10,
    HS_FIND_CR_OVERWRITE = 11,
    HS_FIND_NONSTANDARD_NEWLINE = 12,
    HS_FIND_BIDI_OVERRIDE = 13,
    HS_FIND_UNICODE_TAG = 14,
    HS_FIND_ZERO_WIDTH = 15,
    HS_FIND_NUL_BYTE = 16,
    HS_FIND_C0_CONTROL = 17,
    HS_FIND_ZALGO_DOS = 18,
    HS_FIND_HOMOGLYPH = 19,
    HS_FIND_HORIZONTAL_PADDING = 20,
    HS_FIND_LONG_LINE = 21,
    HS_FIND_INVALID_UTF8 = 22,
    HS_FIND_TRUNCATED = 23
} hs_finding_kind_t;

/* Severity levels */
typedef enum hs_severity {
    HS_SEV_INFO = 0,
    HS_SEV_LOW = 1,
    HS_SEV_MEDIUM = 2,
    HS_SEV_HIGH = 3,
    HS_SEV_CRITICAL = 4
} hs_severity_t;

/* Bounded finding span */
typedef struct hs_finding {
    uint32_t kind;      /* hs_finding_kind_t */
    uint32_t severity;  /* hs_severity_t */
    uint32_t offset;    /* byte offset in input */
    uint32_t length;    /* byte length in input */
    uint32_t codepoint; /* Unicode codepoint or raw byte / OSC code */
    uint32_t detail;    /* auxiliary detail (e.g., run length, CSI final byte) */
} hs_finding_t;

/* Caller-allocated fixed scan result struct (zero malloc) */
typedef struct hs_scan_result {
    uint64_t flags;
    uint32_t input_len;
    uint32_t scanned_len;
    uint32_t line_count;
    uint32_t max_line_len;
    uint32_t total_codepoints;

    /* Newline & CR forensics */
    uint32_t trailing_lf_only;
    uint32_t embedded_lf_count;
    uint32_t total_lf_count;
    uint32_t crlf_count;
    uint32_t raw_cr_count;
    uint32_t cr_overwrite_detected;
    uint32_t nonstandard_newline_count;

    /* Escape / Spoofing counters */
    uint32_t bracketed_paste_count;
    uint32_t ansi_csi_count;
    uint32_t ansi_cursor_erase_count;
    uint32_t ansi_conceal_count;
    uint32_t ansi_osc_count;
    uint32_t osc52_count;
    uint32_t osc8_count;
    uint32_t osc_title_count;
    uint32_t ansi_dcs_apc_count;

    /* Unicode & Control counters */
    uint32_t bidi_count;
    uint32_t unicode_tag_count;
    uint32_t zero_width_count;
    uint32_t nul_count;
    uint32_t c0_control_count;
    uint32_t invalid_utf8_count;

    /* Zalgo / Homoglyph / Padding counters */
    uint32_t combining_mark_count;
    uint32_t max_combining_run;
    uint32_t homoglyph_count;
    uint32_t horizontal_padding_count;
    uint32_t max_horizontal_pad;

    /* Decoded hidden Unicode Tag ASCII payload (U+E0000..U+E007F) */
    uint32_t tag_payload_len;
    char     tag_payload[HS_MAX_TAG_PAYLOAD];

    /* Bounded finding spans */
    uint32_t     finding_count;
    uint32_t     total_findings_seen;
    hs_finding_t findings[HS_MAX_FINDINGS];
} hs_scan_result_t;

/* Native C11 batch benchmark metrics (nanoseconds) */
typedef struct hs_bench_result {
    uint32_t iterations;
    uint32_t payload_bytes;
    uint64_t p50_ns;
    uint64_t p95_ns;
    uint64_t p99_ns;
    uint64_t min_ns;
    uint64_t max_ns;
    uint64_t mean_ns;
} hs_bench_result_t;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(hs_finding_t) == 24, "hs_finding_t ABI size mismatch");
_Static_assert(sizeof(hs_scan_result_t) == 3480, "hs_scan_result_t ABI size mismatch");
_Static_assert(sizeof(hs_bench_result_t) == 56, "hs_bench_result_t ABI size mismatch");
#endif

/*
 * Zero-malloc, strictly O(n) single-pass pre-scanner.
 * Returns 0 on success, -1 on NULL arguments.
 */
int hs_scan_buffer(const uint8_t *input, size_t input_len, hs_scan_result_t *out_result);

/*
 * Zero-malloc, mathematically escape-proof UTF-8 safe display renderer.
 * Converts all ANSI/VT100 escapes, C0/C1 controls, raw CR, BiDi overrides,
 * Unicode Tags, zero-width chars, excess Zalgo combining marks, and (when
 * escape_pango_xml != 0) XML metacharacters into unambiguous visible badges.
 * Writes NUL-terminated UTF-8 string into out_buf (if out_cap > 0).
 * Returns number of bytes written (excluding NUL terminator).
 */
size_t hs_escape_display(
    const uint8_t *input,
    size_t input_len,
    char *out_buf,
    size_t out_cap,
    int escape_pango_xml,
    int *out_truncated
);

/*
 * Native C11 benchmark executing hs_scan_buffer + hs_escape_display over
 * `input` for `iterations` runs (clamped to [1, HS_BENCH_MAX_ITERS]).
 * Zero dynamic allocation; caller provides scratch escape buffer.
 * Returns 0 on success, -1 on invalid arguments.
 */
int hs_bench_batch(
    const uint8_t *input,
    size_t input_len,
    char *escape_scratch,
    size_t escape_scratch_cap,
    uint32_t iterations,
    hs_bench_result_t *out_bench
);

/*
 * Portable constant-memory volatile wipe (explicit_bzero equivalent).
 */
void hs_secure_zero(void *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* HS_LEX_CORE_H */
