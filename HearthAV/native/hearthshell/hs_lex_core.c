#define _POSIX_C_SOURCE 200809L

#include "hs_lex_core.h"

#include <stdbool.h>
#include <string.h>
#include <time.h>

/* ============================================================================
 * Portable volatile memory wipe (zero-malloc, no explicit_bzero portability issues)
 * ============================================================================ */
void hs_secure_zero(void *ptr, size_t len) {
    if (ptr == NULL || len == 0U) {
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    for (size_t i = 0U; i < len; ++i) {
        p[i] = 0U;
    }
}

/* ============================================================================
 * Strict RFC 3629 Single-Pass UTF-8 Decoder
 * Returns 1 on valid UTF-8, 0 on invalid sequence (advances 1 byte).
 * ============================================================================ */
static inline int hs_decode_utf8(
    const uint8_t *buf,
    size_t len,
    size_t pos,
    uint32_t *out_cp,
    size_t *out_adv
) {
    uint8_t b0 = buf[pos];
    if (b0 < 0x80U) {
        *out_cp = (uint32_t)b0;
        *out_adv = 1U;
        return 1;
    }
    if (b0 >= 0xC2U && b0 <= 0xDFU) {
        if (pos + 1U < len) {
            uint8_t b1 = buf[pos + 1U];
            if ((b1 & 0xC0U) == 0x80U) {
                *out_cp = (((uint32_t)(b0 & 0x1FU)) << 6) | (uint32_t)(b1 & 0x3FU);
                *out_adv = 2U;
                return 1;
            }
        }
    } else if (b0 >= 0xE0U && b0 <= 0xEFU) {
        if (pos + 2U < len) {
            uint8_t b1 = buf[pos + 1U];
            uint8_t b2 = buf[pos + 2U];
            if ((b1 & 0xC0U) == 0x80U && (b2 & 0xC0U) == 0x80U) {
                if (!(b0 == 0xE0U && b1 < 0xA0U) &&
                    !(b0 == 0xEDU && b1 >= 0xA0U)) {
                    *out_cp = (((uint32_t)(b0 & 0x0FU)) << 12) |
                              (((uint32_t)(b1 & 0x3FU)) << 6) |
                              (uint32_t)(b2 & 0x3FU);
                    *out_adv = 3U;
                    return 1;
                }
            }
        }
    } else if (b0 >= 0xF0U && b0 <= 0xF4U) {
        if (pos + 3U < len) {
            uint8_t b1 = buf[pos + 1U];
            uint8_t b2 = buf[pos + 2U];
            uint8_t b3 = buf[pos + 3U];
            if ((b1 & 0xC0U) == 0x80U &&
                (b2 & 0xC0U) == 0x80U &&
                (b3 & 0xC0U) == 0x80U) {
                if (!(b0 == 0xF0U && b1 < 0x90U) &&
                    !(b0 == 0xF4U && b1 >= 0x90U)) {
                    *out_cp = (((uint32_t)(b0 & 0x07U)) << 18) |
                              (((uint32_t)(b1 & 0x3FU)) << 12) |
                              (((uint32_t)(b2 & 0x3FU)) << 6) |
                              (uint32_t)(b3 & 0x3FU);
                    *out_adv = 4U;
                    return 1;
                }
            }
        }
    }
    *out_cp = (uint32_t)b0;
    *out_adv = 1U;
    return 0;
}

/* ============================================================================
 * Unicode Classification Helpers (Zero-Allocation Lookup Functions)
 * ============================================================================ */
static inline bool hs_is_bidi_control(uint32_t cp) {
    return (cp >= 0x202AU && cp <= 0x202EU) ||
           (cp >= 0x2066U && cp <= 0x2069U) ||
           cp == 0x200EU || cp == 0x200FU || cp == 0x061CU;
}

static inline bool hs_is_unicode_tag(uint32_t cp) {
    return (cp >= 0xE0000U && cp <= 0xE007FU);
}

static inline bool hs_is_zero_width(uint32_t cp) {
    return (cp >= 0x200BU && cp <= 0x200DU) ||
           cp == 0xFEFFU ||
           (cp >= 0x2060U && cp <= 0x2064U) ||
           (cp >= 0x206AU && cp <= 0x206FU) ||
           cp == 0x00ADU ||
           cp == 0x034FU ||
           cp == 0x180EU ||
           cp == 0x115FU || cp == 0x1160U ||
           cp == 0x17B4U || cp == 0x17B5U ||
           cp == 0x3164U || cp == 0xFFA0U ||
           (cp >= 0xFE00U && cp <= 0xFE0FU) ||
           (cp >= 0xFFF9U && cp <= 0xFFFBU) ||
           (cp >= 0xE0100U && cp <= 0xE01EFU);
}

static inline bool hs_is_unicode_hspace(uint32_t cp) {
    return cp == 0x00A0U ||
           cp == 0x1680U ||
           (cp >= 0x2000U && cp <= 0x200AU) ||
           cp == 0x202FU ||
           cp == 0x205FU ||
           cp == 0x3000U;
}

static inline bool hs_is_unicode_newline(uint32_t cp) {
    return cp == 0x0085U || cp == 0x2028U || cp == 0x2029U;
}

static inline bool hs_is_combining_mark(uint32_t cp) {
    if (cp >= 0x0300U && cp <= 0x036FU) return true;
    if (cp >= 0x1AB0U && cp <= 0x1AFFU) return true;
    if (cp >= 0x1DC0U && cp <= 0x1DFFU) return true;
    if (cp >= 0x20D0U && cp <= 0x20FFU) return true;
    if (cp >= 0xFE20U && cp <= 0xFE2FU) return true;
    if (cp >= 0x0483U && cp <= 0x0489U) return true;
    if ((cp >= 0x0591U && cp <= 0x05BDU) || cp == 0x05BFU ||
        cp == 0x05C1U || cp == 0x05C2U || cp == 0x05C4U ||
        cp == 0x05C5U || cp == 0x05C7U) return true;
    if ((cp >= 0x0610U && cp <= 0x061AU) ||
        (cp >= 0x064BU && cp <= 0x065FU) ||
        cp == 0x0670U ||
        (cp >= 0x06D6U && cp <= 0x06DCU) ||
        (cp >= 0x06DFU && cp <= 0x06E4U) ||
        cp == 0x06E7U || cp == 0x06E8U ||
        (cp >= 0x06EAU && cp <= 0x06EDU)) return true;
    return false;
}

static inline bool hs_is_ascii_alpha(uint32_t cp) {
    return (cp >= 'A' && cp <= 'Z') || (cp >= 'a' && cp <= 'z');
}

static inline bool hs_is_cyrillic_or_greek(uint32_t cp) {
    return (cp >= 0x0370U && cp <= 0x03FFU) || /* Greek & Coptic */
           (cp >= 0x0400U && cp <= 0x052FU) || /* Cyrillic & Supplement */
           (cp >= 0x0530U && cp <= 0x058FU) || /* Armenian */
           (cp >= 0x13A0U && cp <= 0x13FFU) || /* Cherokee */
           (cp >= 0xAB70U && cp <= 0xABBFU) || /* Cherokee Supplement */
           (cp >= 0x0250U && cp <= 0x02AFU) || /* IPA Extensions */
           (cp >= 0x1D00U && cp <= 0x1D7FU) || /* Phonetic Extensions */
           cp == 0x0131U;                      /* Latin Small Letter Dotless I */
}

static inline bool hs_is_strict_latin_lookalike(uint32_t cp) {
    switch (cp) {
        /* Cyrillic strict lookalikes for Latin letters */
        case 0x0410U: case 0x0412U: case 0x0415U: case 0x041AU:
        case 0x041CU: case 0x041DU: case 0x041EU: case 0x0420U:
        case 0x0421U: case 0x0422U: case 0x0425U:
        case 0x0430U: case 0x0435U: case 0x043EU: case 0x0440U:
        case 0x0441U: case 0x0443U: case 0x0445U:
        case 0x0405U: case 0x0406U: case 0x0408U:
        case 0x0455U: case 0x0456U: case 0x0458U:
        case 0x04AEU: case 0x04AFU: case 0x04BBU: case 0x04C0U: case 0x04CFU:
        case 0x0501U: case 0x051BU: case 0x051DU:
        /* Greek strict lookalikes for Latin letters */
        case 0x0391U: case 0x0392U: case 0x0395U: case 0x0396U:
        case 0x0397U: case 0x0399U: case 0x039AU: case 0x039CU:
        case 0x039DU: case 0x039FU: case 0x03A1U: case 0x03A4U:
        case 0x03A5U: case 0x03A7U:
        case 0x03B1U: case 0x03B5U: case 0x03B9U: case 0x03BAU:
        case 0x03BDU: case 0x03BFU: case 0x03C1U: case 0x03C2U:
        case 0x03C4U: case 0x03C5U: case 0x03C7U:
        /* Armenian strict lookalikes */
        case 0x0555U: case 0x0561U: case 0x0563U: case 0x056BU:
        case 0x0570U: case 0x0575U: case 0x0578U: case 0x057DU:
        case 0x0585U:
        /* Cherokee strict lookalikes */
        case 0x13A0U: case 0x13A1U: case 0x13A2U: case 0x13A9U:
        case 0x13AAU: case 0x13ABU: case 0x13ACU: case 0x13B3U:
        case 0x13B7U: case 0x13BBU: case 0x13BEU: case 0x13C0U:
        case 0x13C2U: case 0x13C3U: case 0x13CFU: case 0x13D2U:
        case 0x13D4U: case 0x13D5U: case 0x13D9U: case 0x13DAU:
        case 0x13E2U: case 0x13F4U:
        /* Latin Extended / IPA / Phonetic strict lookalikes */
        case 0x0131U: case 0x0251U: case 0x0261U: case 0x026AU:
        case 0x0280U: case 0x1D04U: case 0x1D0FU:
            return true;
        default:
            return false;
    }
}

static inline bool hs_is_fullwidth_or_math_alpha(uint32_t cp) {
    return (cp >= 0xFF01U && cp <= 0xFF5EU) ||
           (cp >= 0x1D400U && cp <= 0x1D7FFU) ||
           (cp >= 0x2160U && cp <= 0x217FU); /* Roman Numerals */
}

static inline bool hs_is_unicode_dash(uint32_t cp) {
    return (cp >= 0x2010U && cp <= 0x2015U) ||
           cp == 0x2212U || cp == 0xFE58U || cp == 0xFE63U || cp == 0xFF0DU;
}

/* Fast ASCII classification table for 0x00..0x7F:
 * bit 0: token delimiter
 * bit 1: ASCII alpha [A-Za-z]
 * bit 2: safe printable ASCII (0x21..0x7E, not quote/backslash/# or delim)
 * bit 3: Pango XML special (< > & " ')
 */
static const uint8_t HS_ASCII_LUT[256] = {
    /* 0x00..0x0F */ 0,0,0,0,0,0,0,0, 0,1,1,0,0,1,0,0,
    /* 0x10..0x1F */ 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
    /* 0x20..0x27 */ 1,4,9,0,1,4,9,9, /* ' ' ! " # $ % & ' */
    /* 0x28..0x2F */ 1,1,4,4,4,4,4,4, /* ( ) * + , - . / */
    /* 0x30..0x37 */ 4,4,4,4,4,4,4,4, /* 0-7 */
    /* 0x38..0x3F */ 4,4,4,1,9,1,9,4, /* 8 9 : ; < = > ? */
    /* 0x40..0x47 */ 4,6,6,6,6,6,6,6, /* @ A-G */
    /* 0x48..0x4F */ 6,6,6,6,6,6,6,6, /* H-O */
    /* 0x50..0x57 */ 6,6,6,6,6,6,6,6, /* P-W */
    /* 0x58..0x5F */ 6,6,6,4,0,4,4,4, /* X Y Z [ \ ] ^ _ */
    /* 0x60..0x67 */ 1,6,6,6,6,6,6,6, /* ` a-g */
    /* 0x68..0x6F */ 6,6,6,6,6,6,6,6, /* h-o */
    /* 0x70..0x77 */ 6,6,6,6,6,6,6,6, /* p-w */
    /* 0x78..0x7F */ 6,6,6,1,1,1,4,0, /* x y z { | } ~ DEL */
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0
};

/* 256-entry fast escape tables: 0 = safe direct memcpy byte, 1 = special handler */
static const uint8_t HS_ESC_SPECIAL_RAW[256] = {
    1,1,1,1,1,1,1,1, 1,0,0,1,1,1,1,1, /* 0x00..0x0F: only \t(0x09) & \n(0x0A) safe */
    1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1, /* 0x10..0x1F */
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, /* 0x20..0x2F */
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, /* 0x30..0x3F */
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, /* 0x40..0x4F */
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, /* 0x50..0x5F */
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, /* 0x60..0x6F */
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,1, /* 0x70..0x7F: 0x7F DEL special */
    1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1
};

static const uint8_t HS_ESC_SPECIAL_XML[256] = {
    1,1,1,1,1,1,1,1, 1,0,0,1,1,1,1,1, /* 0x00..0x0F */
    1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1, /* 0x10..0x1F */
    0,0,1,0,0,0,1,1, 0,0,0,0,0,0,0,0, /* 0x20..0x2F: "(0x22) &(0x26) '(0x27) */
    0,0,0,0,0,0,0,0, 0,0,0,0,1,0,1,0, /* 0x30..0x3F: <(0x3C) >(0x3E) */
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, /* 0x40..0x4F */
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, /* 0x50..0x5F */
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, /* 0x60..0x6F */
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,1, /* 0x70..0x7F */
    1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1
};

static bool hs_buffer_is_pure_ascii(const uint8_t *buf, size_t len) {
    size_t i = 0U;
    while (i + 32U <= len) {
        uint64_t w0, w1, w2, w3;
        memcpy(&w0, buf + i, 8U);
        memcpy(&w1, buf + i + 8U, 8U);
        memcpy(&w2, buf + i + 16U, 8U);
        memcpy(&w3, buf + i + 24U, 8U);
        if (((w0 | w1 | w2 | w3) & UINT64_C(0x8080808080808080)) != 0U) {
            return false;
        }
        i += 32U;
    }
    while (i + 8U <= len) {
        uint64_t w;
        memcpy(&w, buf + i, 8U);
        if ((w & UINT64_C(0x8080808080808080)) != 0U) {
            return false;
        }
        i += 8U;
    }
    while (i < len) {
        if ((buf[i] & 0x80U) != 0U) {
            return false;
        }
        i++;
    }
    return true;
}

static bool hs_is_token_delimiter(uint32_t cp) {
    return (cp < 128U) && ((HS_ASCII_LUT[cp] & 1U) != 0U);
}

/* ============================================================================
 * Bounded Finding Helper
 * ============================================================================ */
static inline void hs_add_finding(
    hs_scan_result_t *res,
    uint32_t kind,
    uint32_t severity,
    size_t offset,
    size_t length,
    uint32_t codepoint,
    uint32_t detail
) {
    res->total_findings_seen++;
    if (__builtin_expect(res->finding_count < HS_MAX_FINDINGS, 0)) {
        hs_finding_t *f = &res->findings[res->finding_count++];
        f->kind = kind;
        f->severity = severity;
        f->offset = (uint32_t)offset;
        f->length = (uint32_t)length;
        f->codepoint = codepoint;
        f->detail = detail;
    } else {
        res->flags |= HS_FLAG_FINDINGS_OVERFLOW;
    }
}

/* ============================================================================
 * VT100 / ECMA-48 Sequence Scanners (Strictly Bounded, Single-Pass O(n))
 * ============================================================================ */
typedef struct hs_sgr_state {
    int fg_kind; /* 0=none, 1=std, 2=bright, 3=256, 4=rgb */
    int fg_v[3];
    int bg_kind;
    int bg_v[3];
} hs_sgr_state_t;

static inline void hs_sgr_reset(hs_sgr_state_t *st) {
    st->fg_kind = 0;
    st->bg_kind = 0;
    st->fg_v[0] = st->fg_v[1] = st->fg_v[2] = 0;
    st->bg_v[0] = st->bg_v[1] = st->bg_v[2] = 0;
}

static inline uint32_t hs_csi_bracketed_paste_code(
    uint8_t final_byte,
    const uint8_t *params,
    size_t plen
) {
    if (final_byte != '~' || plen == 0U) {
        return 0U;
    }
    size_t i = 0U;
    uint32_t val = 0U;
    bool has_digit = false;
    while (i < plen && params[i] >= '0' && params[i] <= '9') {
        has_digit = true;
        if (val < 100000U) {
            val = val * 10U + (uint32_t)(params[i] - '0');
        }
        i++;
    }
    if (!has_digit) {
        return 0U;
    }
    if (i < plen && params[i] != ';' && params[i] != ':') {
        return 0U;
    }
    if (val == 200U || val == 201U) {
        return val;
    }
    return 0U;
}

static bool hs_sgr_same_color(const hs_sgr_state_t *st) {
    if (st->fg_kind == 0 || st->bg_kind == 0) {
        return false;
    }
    if (st->fg_kind == st->bg_kind) {
        if (st->fg_kind == 4) {
            return (st->fg_v[0] == st->bg_v[0] &&
                    st->fg_v[1] == st->bg_v[1] &&
                    st->fg_v[2] == st->bg_v[2]);
        }
        return (st->fg_v[0] == st->bg_v[0]);
    }
    /* Cross-mode match: std 0..7 == 256-color 0..7, bright 0..7 == 256-color 8..15 */
    int fg_idx = -1;
    int bg_idx = -1;
    if (st->fg_kind == 1) fg_idx = st->fg_v[0];
    else if (st->fg_kind == 2) fg_idx = 8 + st->fg_v[0];
    else if (st->fg_kind == 3) fg_idx = st->fg_v[0];
    if (st->bg_kind == 1) bg_idx = st->bg_v[0];
    else if (st->bg_kind == 2) bg_idx = 8 + st->bg_v[0];
    else if (st->bg_kind == 3) bg_idx = st->bg_v[0];
    return (fg_idx >= 0 && fg_idx == bg_idx);
}

static int hs_sgr_read_semicolon_int(const uint8_t *params, size_t plen, size_t *io_pos) {
    size_t i = *io_pos;
    int val = 0;
    while (i < plen && params[i] >= '0' && params[i] <= '9') {
        if (val < 100000) {
            val = val * 10 + (int)(params[i] - '0');
        }
        i++;
    }
    if (i < plen && params[i] == ';') {
        i++;
    }
    *io_pos = i;
    return val;
}

static bool hs_csi_sgr_is_conceal(const uint8_t *params, size_t plen, hs_sgr_state_t *st) {
    if (plen == 0U) {
        hs_sgr_reset(st);
        return false;
    }

    bool concealed = false;
    size_t i = 0U;

    while (i < plen) {
        /* Read primary integer for this semicolon-delimited SGR item */
        int v = 0;
        while (i < plen && params[i] >= '0' && params[i] <= '9') {
            if (v < 100000) {
                v = v * 10 + (int)(params[i] - '0');
            }
            i++;
        }

        /* Read any ITU T.416 colon-delimited subparameters belonging to this item */
        int sub[8];
        size_t nsub = 0U;
        while (i < plen && params[i] == ':') {
            i++;
            int sv = 0;
            while (i < plen && params[i] >= '0' && params[i] <= '9') {
                if (sv < 100000) {
                    sv = sv * 10 + (int)(params[i] - '0');
                }
                i++;
            }
            if (nsub < 8U) {
                sub[nsub++] = sv;
            }
        }

        bool had_semi = false;
        if (i < plen && params[i] == ';') {
            had_semi = true;
            i++;
        } else if (i < plen) {
            /* Non-digit/non-separator CSI param byte (e.g. '?' or '>'): skip item */
            while (i < plen && params[i] != ';') {
                i++;
            }
            if (i < plen && params[i] == ';') {
                i++;
            }
            continue;
        }

        if (v == 0) {
            hs_sgr_reset(st);
        } else if (v == 8) {
            concealed = true;
        } else if (v == 39) {
            st->fg_kind = 0;
        } else if (v == 49) {
            st->bg_kind = 0;
        } else if (v >= 30 && v <= 37) {
            st->fg_kind = 1;
            st->fg_v[0] = v - 30;
        } else if (v >= 40 && v <= 47) {
            st->bg_kind = 1;
            st->bg_v[0] = v - 40;
        } else if (v >= 90 && v <= 97) {
            st->fg_kind = 2;
            st->fg_v[0] = v - 90;
        } else if (v >= 100 && v <= 107) {
            st->bg_kind = 2;
            st->bg_v[0] = v - 100;
        } else if (v == 38 || v == 48) {
            int *dst_kind = (v == 38) ? &st->fg_kind : &st->bg_kind;
            int *dst_v = (v == 38) ? st->fg_v : st->bg_v;
            if (nsub > 0U) {
                /* ITU T.416 colon form: 38:5:idx or 38:2:cs:R:G:B or 38:2:R:G:B */
                if (sub[0] == 5 && nsub >= 2U) {
                    *dst_kind = 3;
                    dst_v[0] = sub[1];
                } else if (sub[0] == 2 && nsub >= 5U) {
                    *dst_kind = 4;
                    dst_v[0] = sub[2];
                    dst_v[1] = sub[3];
                    dst_v[2] = sub[4];
                } else if (sub[0] == 2 && nsub == 4U) {
                    *dst_kind = 4;
                    dst_v[0] = sub[1];
                    dst_v[1] = sub[2];
                    dst_v[2] = sub[3];
                }
            } else if (had_semi && i < plen) {
                /* Semicolon form: 38;5;idx or 38;2;R;G;B */
                int mode = hs_sgr_read_semicolon_int(params, plen, &i);
                if (mode == 5 && i <= plen) {
                    int idx = hs_sgr_read_semicolon_int(params, plen, &i);
                    *dst_kind = 3;
                    dst_v[0] = idx;
                } else if (mode == 2 && i <= plen) {
                    int r = hs_sgr_read_semicolon_int(params, plen, &i);
                    int g = hs_sgr_read_semicolon_int(params, plen, &i);
                    int b = hs_sgr_read_semicolon_int(params, plen, &i);
                    *dst_kind = 4;
                    dst_v[0] = r;
                    dst_v[1] = g;
                    dst_v[2] = b;
                }
            }
        }

        if (hs_sgr_same_color(st)) {
            concealed = true;
        }
    }

    return concealed || hs_sgr_same_color(st);
}

static bool hs_csi_is_cursor_or_erase(uint8_t final_byte, const uint8_t *params, size_t plen) {
    switch (final_byte) {
        case 'A': case 'B': case 'C': case 'D':
        case 'E': case 'F': case 'G': case 'H':
        case 'J': case 'K': case 'L': case 'M':
        case 'P': case 'S': case 'T': case 'X':
        case '@': case 'f': case 's': case 'u':
            return true;
        case 'l':
        case 'h':
            /* Private modes like ?25l (hide cursor), ?1049h / ?47h (alt screen) */
            if (plen >= 2U && params[0] == '?') {
                return true;
            }
            return false;
        default:
            return false;
    }
}

/* Scan CSI starting right after ESC [ or 0x9B / U+009B. Returns end index. */
static size_t hs_parse_csi_span(
    const uint8_t *buf,
    size_t len,
    size_t body_start,
    size_t *out_param_end,
    uint8_t *out_final
) {
    size_t p = body_start;
    while (p < len && buf[p] >= 0x30U && buf[p] <= 0x3FU) {
        p++;
    }
    *out_param_end = p;
    while (p < len && buf[p] >= 0x20U && buf[p] <= 0x2FU) {
        p++;
    }
    if (p < len && buf[p] >= 0x40U && buf[p] <= 0x7EU) {
        *out_final = buf[p];
        return p + 1U;
    }
    *out_final = 0U;
    return p;
}

/* Scan OSC/DCS/SOS/PM/APC payload until BEL (0x07), ST (ESC \), 0x9C, U+009C, or EOF. */
static size_t hs_parse_string_esc_span(const uint8_t *buf, size_t len, size_t body_start) {
    size_t p = body_start;
    while (p < len) {
        uint8_t b = buf[p];
        if (b == 0x07U) {
            return p + 1U;
        }
        if (b == 0x1BU && p + 1U < len && buf[p + 1U] == '\\') {
            return p + 2U;
        }
        if (b == 0x9CU) {
            return p + 1U;
        }
        if (b == 0xC2U && p + 1U < len && buf[p + 1U] == 0x9CU) {
            return p + 2U;
        }
        p++;
    }
    return len;
}

static int hs_parse_osc_code(const uint8_t *buf, size_t start, size_t end) {
    size_t p = start;
    int code = 0;
    bool has_digit = false;
    while (p < end && buf[p] >= '0' && buf[p] <= '9') {
        has_digit = true;
        if (code < 100000) {
            code = code * 10 + (int)(buf[p] - '0');
        }
        p++;
    }
    if (!has_digit) {
        return -1;
    }
    if (p < end && buf[p] != ';' && buf[p] != 0x07U && buf[p] != 0x1BU &&
        buf[p] != 0x9CU && buf[p] != 0xC2U) {
        return -1;
    }
    return code;
}

/* ============================================================================
 * Per-Token Homoglyph State
 * ============================================================================ */
typedef struct hs_tok_state {
    bool     active;
    bool     in_quote;
    bool     in_comment;
    size_t   start_offset;
    bool     has_ascii_alpha;
    bool     has_cyr_or_greek;
    bool     has_strict_lookalike;
    bool     all_strict_lookalike;
    uint32_t char_count;
    uint32_t first_confusable_cp;
    size_t   first_confusable_off;
} hs_tok_state_t;

static inline void hs_tok_reset(hs_tok_state_t *ts) {
    ts->active = false;
    ts->in_quote = false;
    ts->in_comment = false;
    ts->start_offset = 0U;
    ts->has_ascii_alpha = false;
    ts->has_cyr_or_greek = false;
    ts->has_strict_lookalike = false;
    ts->all_strict_lookalike = true;
    ts->char_count = 0U;
    ts->first_confusable_cp = 0U;
    ts->first_confusable_off = 0U;
}

static inline void hs_tok_flush(hs_tok_state_t *ts, size_t end_offset, hs_scan_result_t *res) {
    if (!ts->active) {
        return;
    }
    if (!ts->has_cyr_or_greek) {
        ts->active = false;
        ts->has_ascii_alpha = false;
        ts->char_count = 0U;
        return;
    }
    bool mixed_script = (ts->has_ascii_alpha && ts->has_cyr_or_greek);
    bool unquoted_lookalike_word = (!ts->in_quote && !ts->in_comment &&
                                    ts->has_strict_lookalike &&
                                    ts->all_strict_lookalike);
    if (mixed_script || unquoted_lookalike_word) {
        res->flags |= HS_FLAG_HOMOGLYPH_MIXED_SCRIPT;
        res->homoglyph_count++;
        hs_add_finding(
            res,
            HS_FIND_HOMOGLYPH,
            HS_SEV_HIGH,
            ts->start_offset,
            end_offset > ts->start_offset ? (end_offset - ts->start_offset) : 1U,
            ts->first_confusable_cp,
            mixed_script ? 1U : 2U
        );
    }
    hs_tok_reset(ts);
}

/* ============================================================================
 * Main Zero-Malloc Linear O(n) Pre-Scanner
 * ============================================================================ */
int hs_scan_buffer(const uint8_t *input, size_t input_len, hs_scan_result_t *out_result) {
    if (out_result == NULL || (input == NULL && input_len > 0U)) {
        return -1;
    }

    /* Zero scalar metadata and tag_payload (findings[0..finding_count-1] written before read) */
    memset(out_result, 0, offsetof(hs_scan_result_t, findings));

    size_t scan_len = input_len;
    if (input_len > HS_MAX_INPUT_BYTES) {
        scan_len = HS_MAX_INPUT_BYTES;
        out_result->flags |= HS_FLAG_TRUNCATED;
        hs_add_finding(
            out_result,
            HS_FIND_TRUNCATED,
            HS_SEV_HIGH,
            HS_MAX_INPUT_BYTES,
            0U,
            0U,
            (uint32_t)(input_len > UINT32_MAX ? UINT32_MAX : input_len)
        );
    }

    out_result->input_len = (uint32_t)(input_len > UINT32_MAX ? UINT32_MAX : input_len);
    out_result->scanned_len = (uint32_t)scan_len;
    out_result->line_count = (scan_len > 0U) ? 1U : 0U;

    size_t pos = 0U;
    size_t line_start = 0U;
    bool line_has_visible = false;
    bool line_saw_raw_cr = false;
    bool cr_overwrite_emitted_on_line = false;
    bool trailing_lf = false;

    /* Quote & comment tracking (for accurate homoglyph + padding heuristics) */
    bool in_squote = false;
    bool in_dquote = false;
    bool in_comment = false;
    bool prev_was_delim = true;
    bool escaped = false;

    /* Zalgo combining-mark run tracking */
    uint32_t comb_run = 0U;
    size_t comb_run_start = 0U;
    bool zalgo_run_emitted = false;

    hs_tok_state_t tok;
    hs_tok_reset(&tok);
    hs_sgr_state_t sgr_state;
    hs_sgr_reset(&sgr_state);

    /* Ultra-fast SWAR pure-ASCII pass (zero non-ASCII bytes -> zero UTF-8/homoglyph/BiDi/Zalgo possible) */
    if (hs_buffer_is_pure_ascii(input, scan_len)) {
        out_result->total_codepoints = (uint32_t)scan_len;
        while (pos < scan_len) {
            /* 8-byte SWAR fast-skip when all bytes are in [0x20..0x7E] and not 8 consecutive spaces */
            if (!line_saw_raw_cr) {
                while (pos + 8U <= scan_len) {
                    uint64_t w;
                    memcpy(&w, input + pos, 8U);
                    uint64_t m_hi = (w + UINT64_C(0x0101010101010101)) & UINT64_C(0x8080808080808080);
                    uint64_t m_lo = (w - UINT64_C(0x2020202020202020)) & UINT64_C(0x8080808080808080);
                    if ((m_hi | m_lo) != 0U) {
                        break;
                    }
                    if (w == UINT64_C(0x2020202020202020)) {
                        /* Back up to start of consecutive space/tab run (at most 7 bytes) */
                        size_t back = 0U;
                        while (pos > line_start && back < 7U && (input[pos - 1U] == ' ' || input[pos - 1U] == '\t')) {
                            pos--;
                            back++;
                        }
                        break;
                    }
                    line_has_visible = true;
                    pos += 8U;
                }
                if (pos >= scan_len) {
                    break;
                }
            }

            uint8_t b0 = input[pos];
            if (b0 >= 0x21U && b0 <= 0x7EU) {
                if (line_saw_raw_cr && !cr_overwrite_emitted_on_line) {
                    out_result->cr_overwrite_detected = 1U;
                    out_result->flags |= HS_FLAG_CR_OVERWRITE;
                    cr_overwrite_emitted_on_line = true;
                    hs_add_finding(out_result, HS_FIND_CR_OVERWRITE, HS_SEV_CRITICAL,
                                   pos, 1U, (uint32_t)b0, 1U);
                }
                line_has_visible = true;
                pos++;
                while (pos < scan_len && input[pos] >= 0x21U && input[pos] <= 0x7EU) {
                    pos++;
                }
                continue;
            }
            if (b0 == ' ' || b0 == '\t') {
                if (b0 == ' ' && (pos + 1U >= scan_len || (input[pos + 1U] != ' ' && input[pos + 1U] != '\t'))) {
                    pos++;
                    continue;
                }
                size_t run_start = pos;
                uint32_t run_spaces = 0U;
                uint32_t run_tabs = 0U;
                while (pos < scan_len) {
                    uint8_t c = input[pos];
                    if (c == ' ') { run_spaces++; pos++; }
                    else if (c == '\t') { run_tabs++; pos++; }
                    else break;
                }
                uint32_t total_ws = run_spaces + run_tabs;
                if (total_ws >= HS_HORIZONTAL_PAD_THRESHOLD || run_tabs >= HS_TAB_PAD_THRESHOLD) {
                    bool has_following_content = (pos < scan_len && (input[pos] != '\n' || (pos + 1U < scan_len)));
                    bool line_in_comment = false;
                    if (!has_following_content) {
                        /* Only scan current line for unquoted '#' if padding ends right at EOF/trailing LF */
                        bool sq = false, dq = false, esc = false, delim = true;
                        for (size_t k = line_start; k < run_start; ++k) {
                            uint8_t ck = input[k];
                            if (!esc && ck == '\'' && !dq) { sq = !sq; delim = true; continue; }
                            if (!esc && ck == '"' && !sq) { dq = !dq; delim = true; continue; }
                            if (!sq && !dq && !esc && ck == '#' && delim) { line_in_comment = true; break; }
                            if (!sq && ck == '\\') { esc = !esc; delim = false; continue; }
                            esc = false;
                            delim = (HS_ASCII_LUT[ck] & 1U) != 0U;
                        }
                    }
                    if (has_following_content || line_in_comment) {
                        out_result->flags |= HS_FLAG_HORIZONTAL_PADDING;
                        out_result->horizontal_padding_count++;
                        if (total_ws > out_result->max_horizontal_pad) {
                            out_result->max_horizontal_pad = total_ws;
                        }
                        hs_add_finding(out_result, HS_FIND_HORIZONTAL_PADDING, HS_SEV_HIGH,
                                       run_start, pos - run_start, 0U, total_ws);
                    }
                }
                continue;
            }
            if (b0 == '\n') {
                size_t line_bytes = pos - line_start;
                if (line_bytes > out_result->max_line_len) {
                    out_result->max_line_len = (uint32_t)line_bytes;
                }
                if (line_bytes > HS_LONG_LINE_THRESHOLD) {
                    out_result->flags |= HS_FLAG_LONG_LINE;
                    hs_add_finding(out_result, HS_FIND_LONG_LINE, HS_SEV_MEDIUM,
                                   line_start, line_bytes, 0U, (uint32_t)line_bytes);
                }
                out_result->total_lf_count++;
                if (pos + 1U == scan_len) {
                    trailing_lf = true;
                } else {
                    out_result->embedded_lf_count++;
                    out_result->line_count++;
                }
                line_start = pos + 1U;
                line_has_visible = false;
                line_saw_raw_cr = false;
                cr_overwrite_emitted_on_line = false;
                pos++;
                continue;
            }
            if (b0 == '\r') {
                if (pos + 1U < scan_len && input[pos + 1U] == '\n') {
                    out_result->crlf_count++;
                    pos++;
                    continue;
                }
                out_result->raw_cr_count++;
                out_result->flags |= HS_FLAG_RAW_CR;
                if (line_has_visible) {
                    out_result->cr_overwrite_detected = 1U;
                    out_result->flags |= HS_FLAG_CR_OVERWRITE;
                    cr_overwrite_emitted_on_line = true;
                    hs_add_finding(out_result, HS_FIND_CR_OVERWRITE, HS_SEV_CRITICAL,
                                   pos, 1U, 0x0DU, 0U);
                } else {
                    hs_add_finding(out_result, HS_FIND_RAW_CR, HS_SEV_HIGH,
                                   pos, 1U, 0x0DU, 0U);
                }
                line_saw_raw_cr = true;
                pos++;
                continue;
            }
            if (b0 == 0x1BU) {
                /* Adjust total_codepoints for multi-byte escape sequence handled as 1 event */
                if (pos + 1U < scan_len) {
                    uint8_t b1 = input[pos + 1U];
                    if (b1 == '[') {
                        size_t param_end = 0U;
                        uint8_t final_byte = 0U;
                        size_t end = hs_parse_csi_span(input, scan_len, pos + 2U, &param_end, &final_byte);
                        size_t plen = param_end - (pos + 2U);
                        const uint8_t *params = input + pos + 2U;
                        out_result->flags |= HS_FLAG_ANSI_CSI;
                        out_result->ansi_csi_count++;
                        uint32_t bp_code = hs_csi_bracketed_paste_code(final_byte, params, plen);
                        if (bp_code != 0U) {
                            out_result->flags |= HS_FLAG_BRACKETED_PASTE_BREAK;
                            out_result->bracketed_paste_count++;
                            hs_add_finding(out_result, HS_FIND_BRACKETED_PASTE_BREAK, HS_SEV_CRITICAL,
                                           pos, end - pos, bp_code, (uint32_t)final_byte);
                        } else if (final_byte == 'm' && hs_csi_sgr_is_conceal(params, plen, &sgr_state)) {
                            out_result->flags |= HS_FLAG_ANSI_CONCEAL;
                            out_result->ansi_conceal_count++;
                            hs_add_finding(out_result, HS_FIND_ANSI_CONCEAL, HS_SEV_CRITICAL,
                                           pos, end - pos, 0x1BU, (uint32_t)final_byte);
                        } else if (hs_csi_is_cursor_or_erase(final_byte, params, plen)) {
                            out_result->flags |= HS_FLAG_ANSI_CURSOR_ERASE;
                            out_result->ansi_cursor_erase_count++;
                            hs_add_finding(out_result, HS_FIND_ANSI_CURSOR_ERASE, HS_SEV_CRITICAL,
                                           pos, end - pos, 0x1BU, (uint32_t)final_byte);
                        } else {
                            hs_add_finding(out_result, HS_FIND_ANSI_CSI, HS_SEV_HIGH,
                                           pos, end - pos, 0x1BU, (uint32_t)final_byte);
                        }
                        out_result->total_codepoints -= (uint32_t)((end - pos) - 1U);
                        pos = end;
                        continue;
                    } else if (b1 == ']') {
                        size_t end = hs_parse_string_esc_span(input, scan_len, pos + 2U);
                        int osc_code = hs_parse_osc_code(input, pos + 2U, end);
                        out_result->flags |= HS_FLAG_ANSI_OSC;
                        out_result->ansi_osc_count++;
                        if (osc_code == 52) {
                            out_result->flags |= HS_FLAG_OSC52_CLIPBOARD;
                            out_result->osc52_count++;
                            hs_add_finding(out_result, HS_FIND_OSC52_CLIPBOARD, HS_SEV_CRITICAL,
                                           pos, end - pos, 52U, 0U);
                        } else if (osc_code == 8) {
                            out_result->flags |= HS_FLAG_OSC8_HYPERLINK;
                            out_result->osc8_count++;
                            hs_add_finding(out_result, HS_FIND_OSC8_HYPERLINK, HS_SEV_HIGH,
                                           pos, end - pos, 8U, 0U);
                        } else if (osc_code == 0 || osc_code == 1 || osc_code == 2) {
                            out_result->flags |= HS_FLAG_OSC_TITLE;
                            out_result->osc_title_count++;
                            hs_add_finding(out_result, HS_FIND_OSC_TITLE, HS_SEV_HIGH,
                                           pos, end - pos, (uint32_t)osc_code, 0U);
                        } else {
                            hs_add_finding(out_result, HS_FIND_ANSI_OSC, HS_SEV_HIGH,
                                           pos, end - pos, osc_code >= 0 ? (uint32_t)osc_code : 0U, 0U);
                        }
                        out_result->total_codepoints -= (uint32_t)((end - pos) - 1U);
                        pos = end;
                        continue;
                    } else if (b1 == 'P' || b1 == 'X' || b1 == '^' || b1 == '_') {
                        size_t end = hs_parse_string_esc_span(input, scan_len, pos + 2U);
                        out_result->flags |= HS_FLAG_ANSI_DCS_APC_SOS_PM;
                        out_result->ansi_dcs_apc_count++;
                        hs_add_finding(out_result, HS_FIND_ANSI_DCS_APC_SOS_PM, HS_SEV_HIGH,
                                       pos, end - pos, (uint32_t)b1, 0U);
                        out_result->total_codepoints -= (uint32_t)((end - pos) - 1U);
                        pos = end;
                        continue;
                    } else if (b1 == 'M' || b1 == '7' || b1 == '8' || b1 == 'c') {
                        out_result->flags |= (HS_FLAG_ANSI_CURSOR_ERASE | HS_FLAG_C0_CONTROL);
                        out_result->ansi_cursor_erase_count++;
                        out_result->c0_control_count++;
                        hs_add_finding(out_result, HS_FIND_ANSI_CURSOR_ERASE, HS_SEV_CRITICAL,
                                       pos, 2U, 0x1BU, (uint32_t)b1);
                        out_result->total_codepoints -= 1U;
                        pos += 2U;
                        continue;
                    }
                }
                size_t adv_e = (pos + 1U < scan_len && input[pos + 1U] >= 0x20U && input[pos + 1U] <= 0x7EU) ? 2U : 1U;
                out_result->flags |= HS_FLAG_C0_CONTROL;
                out_result->c0_control_count++;
                hs_add_finding(out_result, HS_FIND_C0_CONTROL, HS_SEV_HIGH, pos, adv_e, 0x1BU, 0U);
                if (adv_e > 1U) out_result->total_codepoints -= (uint32_t)(adv_e - 1U);
                pos += adv_e;
                continue;
            }
            if (b0 == 0x00U) {
                out_result->flags |= HS_FLAG_NUL_BYTE;
                out_result->nul_count++;
                hs_add_finding(out_result, HS_FIND_NUL_BYTE, HS_SEV_HIGH, pos, 1U, 0U, 0U);
                pos++;
                continue;
            }
            if (b0 == 0x0BU || b0 == 0x0CU) {
                out_result->flags |= HS_FLAG_NONSTANDARD_NEWLINE;
                out_result->nonstandard_newline_count++;
                hs_add_finding(out_result, HS_FIND_NONSTANDARD_NEWLINE, HS_SEV_HIGH,
                               pos, 1U, (uint32_t)b0, 0U);
                pos++;
                continue;
            }
            /* Other C0 or 0x7F DEL */
            out_result->flags |= HS_FLAG_C0_CONTROL;
            out_result->c0_control_count++;
            hs_add_finding(out_result, HS_FIND_C0_CONTROL, HS_SEV_HIGH, pos, 1U, (uint32_t)b0, 0U);
            pos++;
        }

        if (scan_len > line_start) {
            size_t line_bytes = scan_len - line_start;
            if (line_bytes > out_result->max_line_len) {
                out_result->max_line_len = (uint32_t)line_bytes;
            }
            if (line_bytes > HS_LONG_LINE_THRESHOLD) {
                out_result->flags |= HS_FLAG_LONG_LINE;
                hs_add_finding(out_result, HS_FIND_LONG_LINE, HS_SEV_MEDIUM,
                               line_start, line_bytes, 0U, (uint32_t)line_bytes);
            }
        }
        if (out_result->embedded_lf_count > 0U) {
            out_result->flags |= HS_FLAG_EMBEDDED_LF;
        }
        if (out_result->total_lf_count == 1U && trailing_lf &&
            out_result->embedded_lf_count == 0U && out_result->raw_cr_count == 0U) {
            out_result->trailing_lf_only = 1U;
            out_result->flags |= HS_FLAG_TRAILING_LF_ONLY;
        }
        return 0;
    }

    while (pos < scan_len) {
        uint8_t b0 = input[pos];

        /* --------------------------------------------------------------------
         * 1. Fast Path for ALL Printable ASCII (0x21..0x7E) (Most Frequent!)
         * -------------------------------------------------------------------- */
        if (b0 >= 0x21U && b0 <= 0x7EU) {
            if (__builtin_expect(line_saw_raw_cr && !cr_overwrite_emitted_on_line, 0)) {
                out_result->cr_overwrite_detected = 1U;
                out_result->flags |= HS_FLAG_CR_OVERWRITE;
                cr_overwrite_emitted_on_line = true;
                hs_add_finding(out_result, HS_FIND_CR_OVERWRITE, HS_SEV_CRITICAL,
                               pos, 1U, (uint32_t)b0, 1U);
            }
            line_has_visible = true;
            comb_run = 0U;
            zalgo_run_emitted = false;

            uint8_t cls = HS_ASCII_LUT[b0];
            if ((cls & 4U) != 0U) {
                escaped = false;
                if (!tok.active) {
                    tok.active = true;
                    tok.in_quote = (in_squote || in_dquote);
                    tok.in_comment = in_comment;
                    tok.start_offset = pos;
                    tok.has_cyr_or_greek = false;
                    tok.has_strict_lookalike = false;
                    tok.all_strict_lookalike = false;
                    tok.first_confusable_cp = 0U;
                } else {
                    tok.all_strict_lookalike = false;
                }
                for (;;) {
                    size_t start_p = pos;
                    uint8_t or_cls = HS_ASCII_LUT[input[pos]];
                    pos++;
                    while (pos + 4U <= scan_len) {
                        uint8_t c0 = HS_ASCII_LUT[input[pos]];
                        uint8_t c1 = HS_ASCII_LUT[input[pos + 1U]];
                        uint8_t c2 = HS_ASCII_LUT[input[pos + 2U]];
                        uint8_t c3 = HS_ASCII_LUT[input[pos + 3U]];
                        if (((c0 & c1 & c2 & c3) & 4U) == 0U) break;
                        or_cls |= (uint8_t)(c0 | c1 | c2 | c3);
                        pos += 4U;
                    }
                    while (pos < scan_len) {
                        uint8_t cc = HS_ASCII_LUT[input[pos]];
                        if ((cc & 4U) == 0U) break;
                        or_cls |= cc;
                        pos++;
                    }
                    size_t run = pos - start_p;
                    if ((or_cls & 2U) != 0U) tok.has_ascii_alpha = true;
                    tok.char_count += (uint32_t)run;
                    out_result->total_codepoints += (uint32_t)run;
                    /* Bridge a single space between two safe ASCII tokens when no confusable active */
                    if (!tok.has_cyr_or_greek && pos + 1U < scan_len &&
                        input[pos] == ' ' && (HS_ASCII_LUT[input[pos + 1U]] & 4U) != 0U) {
                        out_result->total_codepoints++;
                        pos++;
                        tok.start_offset = pos;
                        tok.has_ascii_alpha = false;
                        tok.char_count = 0U;
                        continue;
                    }
                    break;
                }
                prev_was_delim = false;
                continue;
            }

            /* Quotes, comments, backslash, or ASCII token delimiter */
            out_result->total_codepoints++;
            if (!in_comment) {
                if (!escaped && b0 == '\'' && !in_dquote) {
                    hs_tok_flush(&tok, pos, out_result);
                    in_squote = !in_squote;
                    prev_was_delim = true;
                    escaped = false;
                    pos++;
                    continue;
                }
                if (!escaped && b0 == '"' && !in_squote) {
                    hs_tok_flush(&tok, pos, out_result);
                    in_dquote = !in_dquote;
                    prev_was_delim = true;
                    escaped = false;
                    pos++;
                    continue;
                }
                if (!in_squote && !in_dquote && !escaped && b0 == '#' && prev_was_delim) {
                    hs_tok_flush(&tok, pos, out_result);
                    in_comment = true;
                    prev_was_delim = false;
                    escaped = false;
                    pos++;
                    continue;
                }
            }
            if (!in_squote && b0 == '\\') {
                escaped = !escaped;
                prev_was_delim = false;
                pos++;
                continue;
            }
            escaped = false;
            if ((cls & 1U) != 0U) {
                hs_tok_flush(&tok, pos, out_result);
                prev_was_delim = true;
            } else {
                if (!tok.active) {
                    tok.active = true;
                    tok.in_quote = (in_squote || in_dquote);
                    tok.in_comment = in_comment;
                    tok.start_offset = pos;
                    tok.has_cyr_or_greek = false;
                    tok.has_strict_lookalike = false;
                    tok.all_strict_lookalike = false;
                    tok.first_confusable_cp = 0U;
                }
                tok.char_count++;
                prev_was_delim = false;
            }
            pos++;
            continue;
        }

        /* --------------------------------------------------------------------
         * 2. Handle Horizontal Whitespace Runs (Spaces / Tabs)
         * -------------------------------------------------------------------- */
        if (b0 == ' ' || b0 == '\t') {
            hs_tok_flush(&tok, pos, out_result);
            comb_run = 0U;
            zalgo_run_emitted = false;
            prev_was_delim = true;
            escaped = false;

            /* Fast path for a single space (the 99% case) */
            if (b0 == ' ' && (pos + 1U >= scan_len || (input[pos + 1U] != ' ' && input[pos + 1U] != '\t'))) {
                out_result->total_codepoints++;
                pos++;
                continue;
            }

            size_t run_start = pos;
            uint32_t run_spaces = 0U;
            uint32_t run_tabs = 0U;
            while (pos < scan_len) {
                uint8_t c = input[pos];
                if (c == ' ') {
                    run_spaces++;
                    pos++;
                } else if (c == '\t') {
                    run_tabs++;
                    pos++;
                } else {
                    break;
                }
            }
            uint32_t total_ws = run_spaces + run_tabs;
            out_result->total_codepoints += total_ws;
            bool pad_triggered = (total_ws >= HS_HORIZONTAL_PAD_THRESHOLD) ||
                                 (run_tabs >= HS_TAB_PAD_THRESHOLD);
            if (pad_triggered) {
                bool has_following_content = (pos < scan_len && (input[pos] != '\n' || (pos + 1U < scan_len)));
                if (has_following_content || in_comment) {
                    out_result->flags |= HS_FLAG_HORIZONTAL_PADDING;
                    out_result->horizontal_padding_count++;
                    if (total_ws > out_result->max_horizontal_pad) {
                        out_result->max_horizontal_pad = total_ws;
                    }
                    hs_add_finding(
                        out_result,
                        HS_FIND_HORIZONTAL_PADDING,
                        HS_SEV_HIGH,
                        run_start,
                        pos - run_start,
                        0U,
                        total_ws
                    );
                }
            }
            continue;
        }

        /* --------------------------------------------------------------------
         * 2b. Handle Newlines (\n) & Carriage Returns (\r)
         * -------------------------------------------------------------------- */
        if (b0 == '\n') {
            hs_tok_flush(&tok, pos, out_result);
            comb_run = 0U;
            zalgo_run_emitted = false;
            out_result->total_codepoints++;

            size_t line_bytes = pos - line_start;
            if (line_bytes > out_result->max_line_len) {
                out_result->max_line_len = (uint32_t)line_bytes;
            }
            if (line_bytes > HS_LONG_LINE_THRESHOLD) {
                out_result->flags |= HS_FLAG_LONG_LINE;
                hs_add_finding(
                    out_result,
                    HS_FIND_LONG_LINE,
                    HS_SEV_MEDIUM,
                    line_start,
                    line_bytes,
                    0U,
                    (uint32_t)line_bytes
                );
            }

            out_result->total_lf_count++;
            if (pos + 1U == scan_len) {
                trailing_lf = true;
            } else {
                out_result->embedded_lf_count++;
                out_result->line_count++;
            }

            line_start = pos + 1U;
            line_has_visible = false;
            line_saw_raw_cr = false;
            cr_overwrite_emitted_on_line = false;
            in_comment = false;
            prev_was_delim = true;
            escaped = false;
            pos++;
            continue;
        }

        if (b0 == '\r') {
            hs_tok_flush(&tok, pos, out_result);
            comb_run = 0U;
            zalgo_run_emitted = false;
            out_result->total_codepoints++;

            if (pos + 1U < scan_len && input[pos + 1U] == '\n') {
                out_result->crlf_count++;
                pos++;
                continue;
            }

            /* Raw CR not immediately followed by LF */
            out_result->raw_cr_count++;
            out_result->flags |= HS_FLAG_RAW_CR;
            if (line_has_visible) {
                out_result->cr_overwrite_detected = 1U;
                out_result->flags |= HS_FLAG_CR_OVERWRITE;
                cr_overwrite_emitted_on_line = true;
                hs_add_finding(
                    out_result,
                    HS_FIND_CR_OVERWRITE,
                    HS_SEV_CRITICAL,
                    pos,
                    1U,
                    0x0DU,
                    0U
                );
            } else {
                hs_add_finding(
                    out_result,
                    HS_FIND_RAW_CR,
                    HS_SEV_HIGH,
                    pos,
                    1U,
                    0x0DU,
                    0U
                );
            }
            line_saw_raw_cr = true;
            prev_was_delim = true;
            escaped = false;
            pos++;
            continue;
        }

        /* --------------------------------------------------------------------
         * 3. Handle 7-bit ESC Sequences (CSI, OSC, DCS, SOS, PM, APC, other)
         * -------------------------------------------------------------------- */
        if (b0 == 0x1BU) {
            hs_tok_flush(&tok, pos, out_result);
            comb_run = 0U;
            zalgo_run_emitted = false;
            out_result->total_codepoints++;

            if (pos + 1U < scan_len) {
                uint8_t b1 = input[pos + 1U];
                if (b1 == '[') {
                    size_t param_end = 0U;
                    uint8_t final_byte = 0U;
                    size_t end = hs_parse_csi_span(input, scan_len, pos + 2U, &param_end, &final_byte);
                    size_t plen = param_end - (pos + 2U);
                    const uint8_t *params = input + pos + 2U;

                    out_result->flags |= HS_FLAG_ANSI_CSI;
                    out_result->ansi_csi_count++;

                    uint32_t bp_code = hs_csi_bracketed_paste_code(final_byte, params, plen);
                    if (bp_code != 0U) {
                        out_result->flags |= HS_FLAG_BRACKETED_PASTE_BREAK;
                        out_result->bracketed_paste_count++;
                        hs_add_finding(
                            out_result,
                            HS_FIND_BRACKETED_PASTE_BREAK,
                            HS_SEV_CRITICAL,
                            pos,
                            end - pos,
                            bp_code,
                            (uint32_t)final_byte
                        );
                    } else if (final_byte == 'm' && hs_csi_sgr_is_conceal(params, plen, &sgr_state)) {
                        out_result->flags |= HS_FLAG_ANSI_CONCEAL;
                        out_result->ansi_conceal_count++;
                        hs_add_finding(
                            out_result,
                            HS_FIND_ANSI_CONCEAL,
                            HS_SEV_CRITICAL,
                            pos,
                            end - pos,
                            0x1BU,
                            (uint32_t)final_byte
                        );
                    } else if (hs_csi_is_cursor_or_erase(final_byte, params, plen)) {
                        out_result->flags |= HS_FLAG_ANSI_CURSOR_ERASE;
                        out_result->ansi_cursor_erase_count++;
                        hs_add_finding(
                            out_result,
                            HS_FIND_ANSI_CURSOR_ERASE,
                            HS_SEV_CRITICAL,
                            pos,
                            end - pos,
                            0x1BU,
                            (uint32_t)final_byte
                        );
                    } else {
                        hs_add_finding(
                            out_result,
                            HS_FIND_ANSI_CSI,
                            HS_SEV_HIGH,
                            pos,
                            end - pos,
                            0x1BU,
                            (uint32_t)final_byte
                        );
                    }
                    pos = end;
                    continue;
                } else if (b1 == ']') {
                    size_t end = hs_parse_string_esc_span(input, scan_len, pos + 2U);
                    int osc_code = hs_parse_osc_code(input, pos + 2U, end);
                    out_result->flags |= HS_FLAG_ANSI_OSC;
                    out_result->ansi_osc_count++;
                    if (osc_code == 52) {
                        out_result->flags |= HS_FLAG_OSC52_CLIPBOARD;
                        out_result->osc52_count++;
                        hs_add_finding(out_result, HS_FIND_OSC52_CLIPBOARD, HS_SEV_CRITICAL,
                                       pos, end - pos, 52U, 0U);
                    } else if (osc_code == 8) {
                        out_result->flags |= HS_FLAG_OSC8_HYPERLINK;
                        out_result->osc8_count++;
                        hs_add_finding(out_result, HS_FIND_OSC8_HYPERLINK, HS_SEV_HIGH,
                                       pos, end - pos, 8U, 0U);
                    } else if (osc_code == 0 || osc_code == 1 || osc_code == 2) {
                        out_result->flags |= HS_FLAG_OSC_TITLE;
                        out_result->osc_title_count++;
                        hs_add_finding(out_result, HS_FIND_OSC_TITLE, HS_SEV_HIGH,
                                       pos, end - pos, (uint32_t)osc_code, 0U);
                    } else {
                        hs_add_finding(out_result, HS_FIND_ANSI_OSC, HS_SEV_HIGH,
                                       pos, end - pos,
                                       osc_code >= 0 ? (uint32_t)osc_code : 0U, 0U);
                    }
                    pos = end;
                    continue;
                } else if (b1 == 'P' || b1 == 'X' || b1 == '^' || b1 == '_') {
                    size_t end = hs_parse_string_esc_span(input, scan_len, pos + 2U);
                    out_result->flags |= HS_FLAG_ANSI_DCS_APC_SOS_PM;
                    out_result->ansi_dcs_apc_count++;
                    hs_add_finding(out_result, HS_FIND_ANSI_DCS_APC_SOS_PM, HS_SEV_HIGH,
                                   pos, end - pos, (uint32_t)b1, 0U);
                    pos = end;
                    continue;
                } else if (b1 == 'M' || b1 == '7' || b1 == '8' || b1 == 'c') {
                    out_result->flags |= (HS_FLAG_ANSI_CURSOR_ERASE | HS_FLAG_C0_CONTROL);
                    out_result->ansi_cursor_erase_count++;
                    out_result->c0_control_count++;
                    hs_add_finding(out_result, HS_FIND_ANSI_CURSOR_ERASE, HS_SEV_CRITICAL,
                                   pos, 2U, 0x1BU, (uint32_t)b1);
                    pos += 2U;
                    continue;
                }
            }
            /* Bare or 2-byte ESC */
            size_t adv = (pos + 1U < scan_len && input[pos + 1U] >= 0x20U && input[pos + 1U] <= 0x7EU) ? 2U : 1U;
            out_result->flags |= HS_FLAG_C0_CONTROL;
            out_result->c0_control_count++;
            hs_add_finding(out_result, HS_FIND_C0_CONTROL, HS_SEV_HIGH, pos, adv, 0x1BU, 0U);
            pos += adv;
            continue;
        }

        /* --------------------------------------------------------------------
         * 4. Handle Raw 8-bit C1 Control Escapes (0x85, 0x90, 0x98, 0x9B, 0x9D, 0x9E, 0x9F)
         *    AND UTF-8 Encoded Codepoints (including UTF-8 C1 U+0085..U+009F)
         * -------------------------------------------------------------------- */
        /* Direct fast-path for pure CJK 3-byte UTF-8 (0xE5..0xE9 -> U+5000..U+9FFF) */
        if (b0 >= 0xE5U && b0 <= 0xE9U && pos + 2U < scan_len &&
            (input[pos + 1U] & 0xC0U) == 0x80U && (input[pos + 2U] & 0xC0U) == 0x80U) {
            if (line_saw_raw_cr && !cr_overwrite_emitted_on_line) {
                out_result->cr_overwrite_detected = 1U;
                out_result->flags |= HS_FLAG_CR_OVERWRITE;
                cr_overwrite_emitted_on_line = true;
                hs_add_finding(out_result, HS_FIND_CR_OVERWRITE, HS_SEV_CRITICAL,
                               pos, 3U, 0x5000U, 1U);
            }
            line_has_visible = true;
            comb_run = 0U;
            zalgo_run_emitted = false;
            escaped = false;
            prev_was_delim = false;
            uint32_t cjk_cnt = 0U;
            do {
                pos += 3U;
                cjk_cnt++;
            } while (pos + 2U < scan_len &&
                     input[pos] >= 0xE5U && input[pos] <= 0xE9U &&
                     (input[pos + 1U] & 0xC0U) == 0x80U &&
                     (input[pos + 2U] & 0xC0U) == 0x80U);
            out_result->total_codepoints += cjk_cnt;
            if (tok.active) {
                tok.all_strict_lookalike = false;
                tok.char_count += cjk_cnt;
            }
            continue;
        }

        /* Direct fast-path for Latin-1 accented 2-byte UTF-8 (0xC3 0x80..0xBF -> U+00C0..U+00FF) */
        if (b0 == 0xC3U && pos + 1U < scan_len && (input[pos + 1U] & 0xC0U) == 0x80U) {
            if (line_saw_raw_cr && !cr_overwrite_emitted_on_line) {
                out_result->cr_overwrite_detected = 1U;
                out_result->flags |= HS_FLAG_CR_OVERWRITE;
                cr_overwrite_emitted_on_line = true;
                hs_add_finding(out_result, HS_FIND_CR_OVERWRITE, HS_SEV_CRITICAL,
                               pos, 2U, 0x00C0U | (uint32_t)(input[pos + 1U] & 0x3FU), 1U);
            }
            line_has_visible = true;
            comb_run = 0U;
            zalgo_run_emitted = false;
            escaped = false;
            prev_was_delim = false;
            out_result->total_codepoints++;
            if (tok.active) {
                tok.all_strict_lookalike = false;
                tok.char_count++;
            }
            pos += 2U;
            continue;
        }

        /* Direct fast-path for U+2000..U+203F (0xE2 0x80 0x80..0xBF: ZWSP, BiDi RLO/LRO/PDF, LS/PS) */
        if (b0 == 0xE2U && pos + 2U < scan_len && input[pos + 1U] == 0x80U &&
            (input[pos + 2U] & 0xC0U) == 0x80U) {
            uint8_t b2 = input[pos + 2U];
            if (b2 >= 0xAAU && b2 <= 0xAEU) {
                comb_run = 0U;
                zalgo_run_emitted = false;
                out_result->total_codepoints++;
                out_result->flags |= HS_FLAG_BIDI_OVERRIDE;
                out_result->bidi_count++;
                hs_add_finding(out_result, HS_FIND_BIDI_OVERRIDE, HS_SEV_CRITICAL,
                               pos, 3U, 0x2000U | (uint32_t)(b2 & 0x3FU), 0U);
                pos += 3U;
                continue;
            }
            if (b2 >= 0x8BU && b2 <= 0x8DU) {
                comb_run = 0U;
                zalgo_run_emitted = false;
                out_result->total_codepoints++;
                out_result->flags |= HS_FLAG_ZERO_WIDTH;
                out_result->zero_width_count++;
                hs_add_finding(out_result, HS_FIND_ZERO_WIDTH, HS_SEV_HIGH,
                               pos, 3U, 0x2000U | (uint32_t)(b2 & 0x3FU), 0U);
                pos += 3U;
                continue;
            }
        }

        uint32_t cp = 0U;
        size_t adv = 1U;
        int utf8_ok = hs_decode_utf8(input, scan_len, pos, &cp, &adv);

        /* Handle 8-bit raw C1 CSI/OSC/DCS/SOS/PM/APC/NEL OR UTF-8 U+0085..U+009F */
        if (cp <= 0x9FU) {
            if (cp == 0x9BU && (utf8_ok || b0 == 0x9BU)) {
                hs_tok_flush(&tok, pos, out_result);
                comb_run = 0U;
                zalgo_run_emitted = false;
                out_result->total_codepoints++;

                size_t param_end = 0U;
                uint8_t final_byte = 0U;
                size_t end = hs_parse_csi_span(input, scan_len, pos + adv, &param_end, &final_byte);
                size_t plen = param_end - (pos + adv);
                const uint8_t *params = input + pos + adv;

                out_result->flags |= HS_FLAG_ANSI_CSI;
                out_result->ansi_csi_count++;

                uint32_t bp_code = hs_csi_bracketed_paste_code(final_byte, params, plen);
                if (bp_code != 0U) {
                    out_result->flags |= HS_FLAG_BRACKETED_PASTE_BREAK;
                    out_result->bracketed_paste_count++;
                    hs_add_finding(out_result, HS_FIND_BRACKETED_PASTE_BREAK, HS_SEV_CRITICAL,
                                   pos, end - pos, bp_code, 0x9BU);
                } else if (final_byte == 'm' && hs_csi_sgr_is_conceal(params, plen, &sgr_state)) {
                    out_result->flags |= HS_FLAG_ANSI_CONCEAL;
                    out_result->ansi_conceal_count++;
                    hs_add_finding(out_result, HS_FIND_ANSI_CONCEAL, HS_SEV_CRITICAL,
                                   pos, end - pos, 0x9BU, (uint32_t)final_byte);
                } else if (hs_csi_is_cursor_or_erase(final_byte, params, plen)) {
                    out_result->flags |= HS_FLAG_ANSI_CURSOR_ERASE;
                    out_result->ansi_cursor_erase_count++;
                    hs_add_finding(out_result, HS_FIND_ANSI_CURSOR_ERASE, HS_SEV_CRITICAL,
                                   pos, end - pos, 0x9BU, (uint32_t)final_byte);
                } else {
                    hs_add_finding(out_result, HS_FIND_ANSI_CSI, HS_SEV_HIGH,
                                   pos, end - pos, 0x9BU, (uint32_t)final_byte);
                }
                pos = end;
                continue;
            }

            if (cp == 0x9DU && (utf8_ok || b0 == 0x9DU)) {
                hs_tok_flush(&tok, pos, out_result);
                comb_run = 0U;
                zalgo_run_emitted = false;
                out_result->total_codepoints++;

                size_t end = hs_parse_string_esc_span(input, scan_len, pos + adv);
                int osc_code = hs_parse_osc_code(input, pos + adv, end);
                out_result->flags |= HS_FLAG_ANSI_OSC;
                out_result->ansi_osc_count++;
                if (osc_code == 52) {
                    out_result->flags |= HS_FLAG_OSC52_CLIPBOARD;
                    out_result->osc52_count++;
                    hs_add_finding(out_result, HS_FIND_OSC52_CLIPBOARD, HS_SEV_CRITICAL,
                                   pos, end - pos, 52U, 0x9DU);
                } else if (osc_code == 8) {
                    out_result->flags |= HS_FLAG_OSC8_HYPERLINK;
                    out_result->osc8_count++;
                    hs_add_finding(out_result, HS_FIND_OSC8_HYPERLINK, HS_SEV_HIGH,
                                   pos, end - pos, 8U, 0x9DU);
                } else if (osc_code == 0 || osc_code == 1 || osc_code == 2) {
                    out_result->flags |= HS_FLAG_OSC_TITLE;
                    out_result->osc_title_count++;
                    hs_add_finding(out_result, HS_FIND_OSC_TITLE, HS_SEV_HIGH,
                                   pos, end - pos, (uint32_t)osc_code, 0x9DU);
                } else {
                    hs_add_finding(out_result, HS_FIND_ANSI_OSC, HS_SEV_HIGH,
                                   pos, end - pos, osc_code >= 0 ? (uint32_t)osc_code : 0U, 0x9DU);
                }
                pos = end;
                continue;
            }

            if ((cp == 0x90U || cp == 0x98U || cp == 0x9EU || cp == 0x9FU) && (utf8_ok || b0 == cp)) {
                hs_tok_flush(&tok, pos, out_result);
                comb_run = 0U;
                zalgo_run_emitted = false;
                out_result->total_codepoints++;

                size_t end = hs_parse_string_esc_span(input, scan_len, pos + adv);
                out_result->flags |= HS_FLAG_ANSI_DCS_APC_SOS_PM;
                out_result->ansi_dcs_apc_count++;
                hs_add_finding(out_result, HS_FIND_ANSI_DCS_APC_SOS_PM, HS_SEV_HIGH,
                               pos, end - pos, cp, 0U);
                pos = end;
                continue;
            }

            if (cp == 0x85U && (utf8_ok || b0 == 0x85U)) {
                hs_tok_flush(&tok, pos, out_result);
                comb_run = 0U;
                zalgo_run_emitted = false;
                out_result->total_codepoints++;

                out_result->flags |= HS_FLAG_NONSTANDARD_NEWLINE;
                out_result->nonstandard_newline_count++;
                hs_add_finding(out_result, HS_FIND_NONSTANDARD_NEWLINE, HS_SEV_HIGH,
                               pos, adv, 0x0085U, 0U);
                pos += adv;
                continue;
            }
        }

        /* Invalid UTF-8 byte */
        if (!utf8_ok) {
            hs_tok_flush(&tok, pos, out_result);
            comb_run = 0U;
            zalgo_run_emitted = false;
            out_result->total_codepoints++;
            out_result->flags |= HS_FLAG_INVALID_UTF8;
            out_result->invalid_utf8_count++;
            hs_add_finding(out_result, HS_FIND_INVALID_UTF8, HS_SEV_MEDIUM,
                           pos, 1U, (uint32_t)b0, 0U);
            pos++;
            continue;
        }

        out_result->total_codepoints++;

        /* Ultra-fast path for benign high-frequency non-ASCII scripts (Latin-1 accented, CJK, Kana) */
        if ((cp >= 0x4E00U && cp <= 0x9FFFU) ||
            (cp >= 0x3040U && cp <= 0x30FFU) ||
            (cp >= 0x00C0U && cp <= 0x00FFU)) {
            if (line_saw_raw_cr && !cr_overwrite_emitted_on_line) {
                out_result->cr_overwrite_detected = 1U;
                out_result->flags |= HS_FLAG_CR_OVERWRITE;
                cr_overwrite_emitted_on_line = true;
                hs_add_finding(out_result, HS_FIND_CR_OVERWRITE, HS_SEV_CRITICAL,
                               pos, adv, cp, 1U);
            }
            line_has_visible = true;
            comb_run = 0U;
            zalgo_run_emitted = false;
            escaped = false;
            prev_was_delim = false;
            if (tok.active) {
                tok.all_strict_lookalike = false;
                tok.char_count++;
            }
            pos += adv;
            continue;
        }

        /* Unicode horizontal whitespace run (U+00A0, U+2000..U+200A, U+202F, U+205F, U+3000) */
        if (hs_is_unicode_hspace(cp)) {
            hs_tok_flush(&tok, pos, out_result);
            comb_run = 0U;
            zalgo_run_emitted = false;
            prev_was_delim = true;
            escaped = false;
            size_t run_start = pos;
            uint32_t total_uws = 1U;
            pos += adv;
            while (pos < scan_len) {
                uint8_t nc = input[pos];
                if (nc == ' ' || nc == '\t') {
                    total_uws++;
                    out_result->total_codepoints++;
                    pos++;
                    continue;
                }
                if (nc >= 0x80U) {
                    uint32_t ncp = 0U;
                    size_t nadv = 1U;
                    if (hs_decode_utf8(input, scan_len, pos, &ncp, &nadv) && hs_is_unicode_hspace(ncp)) {
                        total_uws++;
                        out_result->total_codepoints++;
                        pos += nadv;
                        continue;
                    }
                }
                break;
            }
            if (total_uws >= HS_HORIZONTAL_PAD_THRESHOLD) {
                bool has_following_content = (pos < scan_len && (input[pos] != '\n' || (pos + 1U < scan_len)));
                if (has_following_content || in_comment) {
                    out_result->flags |= HS_FLAG_HORIZONTAL_PADDING;
                    out_result->horizontal_padding_count++;
                    if (total_uws > out_result->max_horizontal_pad) {
                        out_result->max_horizontal_pad = total_uws;
                    }
                    hs_add_finding(
                        out_result,
                        HS_FIND_HORIZONTAL_PADDING,
                        HS_SEV_HIGH,
                        run_start,
                        pos - run_start,
                        cp,
                        total_uws
                    );
                }
            }
            continue;
        }

        /* --------------------------------------------------------------------
         * 5. Classify Valid Codepoints (C0, Nonstandard Newlines, BiDi, Tags,
         *    Zero-Width, Zalgo, Homoglyphs)
         * -------------------------------------------------------------------- */
        if (cp == 0x00U) {
            hs_tok_flush(&tok, pos, out_result);
            comb_run = 0U;
            zalgo_run_emitted = false;
            out_result->flags |= HS_FLAG_NUL_BYTE;
            out_result->nul_count++;
            hs_add_finding(out_result, HS_FIND_NUL_BYTE, HS_SEV_HIGH, pos, 1U, 0U, 0U);
            pos += adv;
            continue;
        }

        if (cp == 0x0BU || cp == 0x0CU || hs_is_unicode_newline(cp)) {
            hs_tok_flush(&tok, pos, out_result);
            comb_run = 0U;
            zalgo_run_emitted = false;
            out_result->flags |= HS_FLAG_NONSTANDARD_NEWLINE;
            out_result->nonstandard_newline_count++;
            hs_add_finding(out_result, HS_FIND_NONSTANDARD_NEWLINE, HS_SEV_HIGH,
                           pos, adv, cp, 0U);
            pos += adv;
            continue;
        }

        if ((cp <= 0x1FU && cp != '\t' && cp != '\n' && cp != '\r') || cp == 0x7FU) {
            hs_tok_flush(&tok, pos, out_result);
            comb_run = 0U;
            zalgo_run_emitted = false;
            out_result->flags |= HS_FLAG_C0_CONTROL;
            out_result->c0_control_count++;
            hs_add_finding(out_result, HS_FIND_C0_CONTROL, HS_SEV_HIGH, pos, adv, cp, 0U);
            pos += adv;
            continue;
        }

        if (hs_is_bidi_control(cp)) {
            comb_run = 0U;
            zalgo_run_emitted = false;
            out_result->flags |= HS_FLAG_BIDI_OVERRIDE;
            out_result->bidi_count++;
            hs_add_finding(out_result, HS_FIND_BIDI_OVERRIDE, HS_SEV_CRITICAL,
                           pos, adv, cp, 0U);
            pos += adv;
            continue;
        }

        if (hs_is_unicode_tag(cp)) {
            comb_run = 0U;
            zalgo_run_emitted = false;
            out_result->flags |= HS_FLAG_UNICODE_TAGS;
            out_result->unicode_tag_count++;
            uint32_t tag_ascii = cp - 0xE0000U;
            if (tag_ascii >= 0x20U && tag_ascii <= 0x7EU &&
                out_result->tag_payload_len + 1U < HS_MAX_TAG_PAYLOAD) {
                out_result->tag_payload[out_result->tag_payload_len++] = (char)tag_ascii;
                out_result->tag_payload[out_result->tag_payload_len] = '\0';
            }
            /* Emit finding for first tag or every 16th to preserve finding budget */
            if (out_result->unicode_tag_count == 1U || (out_result->unicode_tag_count % 16U) == 0U) {
                hs_add_finding(out_result, HS_FIND_UNICODE_TAG, HS_SEV_CRITICAL,
                               pos, adv, cp, tag_ascii);
            }
            pos += adv;
            continue;
        }

        if (hs_is_zero_width(cp)) {
            comb_run = 0U;
            zalgo_run_emitted = false;
            out_result->flags |= HS_FLAG_ZERO_WIDTH;
            out_result->zero_width_count++;
            hs_add_finding(out_result, HS_FIND_ZERO_WIDTH, HS_SEV_HIGH,
                           pos, adv, cp, 0U);
            pos += adv;
            continue;
        }

        /* Visible character encountered on this line */
        if (line_saw_raw_cr && !cr_overwrite_emitted_on_line) {
            out_result->cr_overwrite_detected = 1U;
            out_result->flags |= HS_FLAG_CR_OVERWRITE;
            cr_overwrite_emitted_on_line = true;
            hs_add_finding(out_result, HS_FIND_CR_OVERWRITE, HS_SEV_CRITICAL,
                           pos, adv, cp, 1U);
        }
        line_has_visible = true;

        /* Combining-mark / Zalgo detection */
        if (hs_is_combining_mark(cp)) {
            out_result->combining_mark_count++;
            if (comb_run == 0U) {
                comb_run_start = pos;
            }
            comb_run++;
            if (comb_run > out_result->max_combining_run) {
                out_result->max_combining_run = comb_run;
            }
            if (comb_run >= HS_ZALGO_RUN_THRESHOLD && !zalgo_run_emitted) {
                out_result->flags |= HS_FLAG_ZALGO_DOS;
                zalgo_run_emitted = true;
                hs_add_finding(out_result, HS_FIND_ZALGO_DOS, HS_SEV_HIGH,
                               comb_run_start, (pos + adv) - comb_run_start, cp, comb_run);
            }
            pos += adv;
            continue;
        } else {
            comb_run = 0U;
            zalgo_run_emitted = false;
        }

        /* Fullwidth ASCII / Mathematical Alphanumeric lookalikes (always spoof in shell) */
        if (hs_is_fullwidth_or_math_alpha(cp)) {
            out_result->flags |= HS_FLAG_HOMOGLYPH_MIXED_SCRIPT;
            out_result->homoglyph_count++;
            hs_add_finding(out_result, HS_FIND_HOMOGLYPH, HS_SEV_HIGH,
                           pos, adv, cp, 3U);
        }

        /* Unicode dash in unquoted flag position (e.g., rm −rf) */
        if (hs_is_unicode_dash(cp) && !in_squote && !in_dquote && !in_comment && prev_was_delim) {
            if (pos + adv < scan_len) {
                uint8_t next_b = input[pos + adv];
                if ((next_b >= 'A' && next_b <= 'Z') ||
                    (next_b >= 'a' && next_b <= 'z') ||
                    (next_b >= '0' && next_b <= '9') ||
                    next_b == '-') {
                    out_result->flags |= HS_FLAG_HOMOGLYPH_MIXED_SCRIPT;
                    out_result->homoglyph_count++;
                    hs_add_finding(out_result, HS_FIND_HOMOGLYPH, HS_SEV_HIGH,
                                   pos, adv, cp, 4U);
                }
            }
        }

        /* Quote & comment tracking */
        if (!in_comment) {
            if (!escaped && cp == '\'' && !in_dquote) {
                hs_tok_flush(&tok, pos, out_result);
                in_squote = !in_squote;
                prev_was_delim = true;
                escaped = false;
                pos += adv;
                continue;
            }
            if (!escaped && cp == '"' && !in_squote) {
                hs_tok_flush(&tok, pos, out_result);
                in_dquote = !in_dquote;
                prev_was_delim = true;
                escaped = false;
                pos += adv;
                continue;
            }
            if (!in_squote && !in_dquote && !escaped && cp == '#' && prev_was_delim) {
                hs_tok_flush(&tok, pos, out_result);
                in_comment = true;
                prev_was_delim = false;
                escaped = false;
                pos += adv;
                continue;
            }
        }

        if (!in_squote && cp == '\\') {
            escaped = !escaped;
            prev_was_delim = false;
            pos += adv;
            continue;
        }
        escaped = false;

        /* Token-level mixed-script confusable homoglyph detection */
        if (hs_is_token_delimiter(cp)) {
            hs_tok_flush(&tok, pos, out_result);
            prev_was_delim = true;
        } else {
            if (!tok.active) {
                tok.active = true;
                tok.in_quote = (in_squote || in_dquote);
                tok.in_comment = in_comment;
                tok.start_offset = pos;
                tok.all_strict_lookalike = true;
            }
            tok.char_count++;
            if (hs_is_ascii_alpha(cp)) {
                tok.has_ascii_alpha = true;
                tok.all_strict_lookalike = false;
            } else if (hs_is_cyrillic_or_greek(cp)) {
                tok.has_cyr_or_greek = true;
                if (tok.first_confusable_cp == 0U) {
                    tok.first_confusable_cp = cp;
                    tok.first_confusable_off = pos;
                }
                if (hs_is_strict_latin_lookalike(cp)) {
                    tok.has_strict_lookalike = true;
                } else {
                    tok.all_strict_lookalike = false;
                }
            } else {
                tok.all_strict_lookalike = false;
            }
            prev_was_delim = false;
        }

        pos += adv;
    }

    /* Flush EOF token and trailing line length */
    hs_tok_flush(&tok, scan_len, out_result);

    if (scan_len > line_start) {
        size_t line_bytes = scan_len - line_start;
        if (line_bytes > out_result->max_line_len) {
            out_result->max_line_len = (uint32_t)line_bytes;
        }
        if (line_bytes > HS_LONG_LINE_THRESHOLD) {
            out_result->flags |= HS_FLAG_LONG_LINE;
            hs_add_finding(out_result, HS_FIND_LONG_LINE, HS_SEV_MEDIUM,
                           line_start, line_bytes, 0U, (uint32_t)line_bytes);
        }
    }

    /* Finalize newline flags */
    if (out_result->embedded_lf_count > 0U) {
        out_result->flags |= HS_FLAG_EMBEDDED_LF;
    }
    if (out_result->total_lf_count == 1U && trailing_lf &&
        out_result->embedded_lf_count == 0U && out_result->raw_cr_count == 0U) {
        out_result->trailing_lf_only = 1U;
        out_result->flags |= HS_FLAG_TRAILING_LF_ONLY;
    }

    /* Finalize combining-mark density check (>30% over >=32 codepoints) */
    if (out_result->total_codepoints >= HS_ZALGO_DENSITY_MIN_CHARS &&
        ((uint64_t)out_result->combining_mark_count * 100U) >
            ((uint64_t)out_result->total_codepoints * HS_ZALGO_DENSITY_PCT)) {
        if ((out_result->flags & HS_FLAG_ZALGO_DOS) == 0U) {
            out_result->flags |= HS_FLAG_ZALGO_DOS;
            hs_add_finding(out_result, HS_FIND_ZALGO_DOS, HS_SEV_HIGH,
                           0U, scan_len, 0U, out_result->combining_mark_count);
        }
    }

    return 0;
}

/* ============================================================================
 * Zero-Malloc Mathematically Escape-Proof Display Renderer
 * ============================================================================ */
typedef struct hs_writer {
    char  *buf;
    size_t cap;
    size_t pos;
    int    truncated;
    int    out_full;
} hs_writer_t;

static inline void hs_w_char(hs_writer_t *w, char c) {
    if (w->cap == 0U || w->out_full) {
        w->truncated = 1;
        w->out_full = 1;
        return;
    }
    if (w->pos + 1U < w->cap) {
        w->buf[w->pos++] = c;
    } else {
        w->truncated = 1;
        w->out_full = 1;
    }
}

static inline void hs_w_bytes(hs_writer_t *w, const char *s, size_t n) {
    if (w->cap == 0U || w->out_full) {
        w->truncated = 1;
        w->out_full = 1;
        return;
    }
    size_t avail = (w->pos + 1U < w->cap) ? (w->cap - 1U - w->pos) : 0U;
    size_t copy_n = n <= avail ? n : avail;
    if (copy_n > 0U) {
        memcpy(w->buf + w->pos, s, copy_n);
        w->pos += copy_n;
    }
    if (copy_n < n) {
        w->truncated = 1;
        w->out_full = 1;
    }
}

static inline void hs_w_atomic(hs_writer_t *w, const char *s, size_t n) {
    if (w->cap == 0U || w->out_full) {
        w->truncated = 1;
        w->out_full = 1;
        return;
    }
    size_t avail = (w->pos + 1U < w->cap) ? (w->cap - 1U - w->pos) : 0U;
    if (n <= avail) {
        if (n > 0U) {
            memcpy(w->buf + w->pos, s, n);
            w->pos += n;
        }
    } else {
        w->truncated = 1;
        w->out_full = 1;
    }
}

#define HS_W_LIT(w, lit) hs_w_bytes((w), (lit), sizeof(lit) - 1U)

static inline void hs_w_hex(hs_writer_t *w, uint32_t val, int min_digits) {
    static const char HEX[] = "0123456789ABCDEF";
    char tmp[8];
    int n = 0;
    uint32_t v = val;
    do {
        tmp[n++] = HEX[v & 0xFU];
        v >>= 4;
    } while (v != 0U && n < 8);
    while (n < min_digits && n < 8) {
        tmp[n++] = '0';
    }
    while (n > 0) {
        hs_w_char(w, tmp[--n]);
    }
}

static inline void hs_w_xml_char(hs_writer_t *w, char c, int escape_pango_xml) {
    if (escape_pango_xml) {
        const char *rep = NULL;
        size_t rlen = 0U;
        switch (c) {
            case '<': rep = "&lt;"; rlen = 4U; break;
            case '>': rep = "&gt;"; rlen = 4U; break;
            case '&': rep = "&amp;"; rlen = 5U; break;
            case '"': rep = "&quot;"; rlen = 6U; break;
            case '\'': rep = "&#39;"; rlen = 5U; break;
            default: break;
        }
        if (rep != NULL) {
            hs_w_atomic(w, rep, rlen);
            return;
        }
    }
    hs_w_char(w, c);
}

static inline void hs_w_bidi_badge(hs_writer_t *w, uint32_t cp) {
    switch (cp) {
        case 0x202AU: HS_W_LIT(w, "[LRE U+202A]"); break;
        case 0x202BU: HS_W_LIT(w, "[RLE U+202B]"); break;
        case 0x202CU: HS_W_LIT(w, "[PDF U+202C]"); break;
        case 0x202DU: HS_W_LIT(w, "[LRO U+202D]"); break;
        case 0x202EU: HS_W_LIT(w, "[RLO U+202E]"); break;
        case 0x2066U: HS_W_LIT(w, "[LRI U+2066]"); break;
        case 0x2067U: HS_W_LIT(w, "[RLI U+2067]"); break;
        case 0x2068U: HS_W_LIT(w, "[FSI U+2068]"); break;
        case 0x2069U: HS_W_LIT(w, "[PDI U+2069]"); break;
        case 0x200EU: HS_W_LIT(w, "[LRM U+200E]"); break;
        case 0x200FU: HS_W_LIT(w, "[RLM U+200F]"); break;
        case 0x061CU: HS_W_LIT(w, "[ALM U+061C]"); break;
        default:
            HS_W_LIT(w, "[BIDI U+");
            hs_w_hex(w, cp, 4);
            hs_w_char(w, ']');
            break;
    }
}

static inline void hs_w_zw_badge(hs_writer_t *w, uint32_t cp) {
    switch (cp) {
        case 0x200BU: HS_W_LIT(w, "[ZWSP]"); break;
        case 0x200CU: HS_W_LIT(w, "[ZWNJ]"); break;
        case 0x200DU: HS_W_LIT(w, "[ZWJ]"); break;
        case 0xFEFFU: HS_W_LIT(w, "[BOM]"); break;
        case 0x2060U: HS_W_LIT(w, "[WJ]"); break;
        case 0x00ADU: HS_W_LIT(w, "[SHY]"); break;
        case 0x034FU: HS_W_LIT(w, "[CGJ]"); break;
        case 0x3164U: HS_W_LIT(w, "[HF U+3164]"); break;
        case 0xFFA0U: HS_W_LIT(w, "[HWHF U+FFA0]"); break;
        default:
            HS_W_LIT(w, "[INVIS U+");
            hs_w_hex(w, cp, 4);
            hs_w_char(w, ']');
            break;
    }
}

size_t hs_escape_display(
    const uint8_t *input,
    size_t input_len,
    char *out_buf,
    size_t out_cap,
    int escape_pango_xml,
    int *out_truncated
) {
    hs_writer_t w;
    w.buf = out_buf;
    w.cap = out_cap;
    w.pos = 0U;
    w.truncated = 0;
    w.out_full = 0;

    if (out_buf == NULL || out_cap == 0U) {
        if (out_truncated != NULL) {
            *out_truncated = (input_len > 0U) ? 1 : 0;
        }
        return 0U;
    }
    if (input == NULL && input_len > 0U) {
        out_buf[0] = '\0';
        if (out_truncated != NULL) {
            *out_truncated = 1;
        }
        return 0U;
    }

    size_t scan_len = input_len;
    if (input_len > HS_MAX_INPUT_BYTES) {
        scan_len = HS_MAX_INPUT_BYTES;
        w.truncated = 1;
    }

    size_t pos = 0U;
    uint32_t comb_run = 0U;

    const uint8_t *fast_tbl = escape_pango_xml ? HS_ESC_SPECIAL_XML : HS_ESC_SPECIAL_RAW;

    /* Fast register-resident loop while at least 32 bytes remain in out_buf */
    if (out_cap > 32U) {
        char *dst = out_buf;
        char *dst_fast_end = out_buf + out_cap - 32U;
        while (pos < scan_len && dst < dst_fast_end) {
            uint8_t b0 = input[pos];
            if (fast_tbl[b0] == 0U) {
                comb_run = 0U;
                size_t rem_out = (size_t)(dst_fast_end - dst);
                size_t rem_in = scan_len - pos;
                size_t lim = rem_out < rem_in ? rem_out : rem_in;
                const uint8_t *p = input + pos;
                const uint8_t *p_lim = p + lim;
                while (p + 8U <= p_lim &&
                       (fast_tbl[p[0]] | fast_tbl[p[1]] | fast_tbl[p[2]] | fast_tbl[p[3]] |
                        fast_tbl[p[4]] | fast_tbl[p[5]] | fast_tbl[p[6]] | fast_tbl[p[7]]) == 0U) {
                    memcpy(dst, p, 8U);
                    dst += 8U;
                    p += 8U;
                }
                while (p < p_lim && fast_tbl[*p] == 0U) {
                    *dst++ = (char)(*p++);
                }
                pos = (size_t)(p - input);
                continue;
            }
            if (b0 < 0x80U) {
                comb_run = 0U;
                if (escape_pango_xml && b0 >= 0x20U && b0 <= 0x7EU) {
                    switch (b0) {
                        case '"':  memcpy(dst, "&quot;", 6U); dst += 6U; pos++; continue;
                        case '\'': memcpy(dst, "&#39;",  5U); dst += 5U; pos++; continue;
                        case '&':  memcpy(dst, "&amp;",  5U); dst += 5U; pos++; continue;
                        case '<':  memcpy(dst, "&lt;",   4U); dst += 4U; pos++; continue;
                        case '>':  memcpy(dst, "&gt;",   4U); dst += 4U; pos++; continue;
                        default: break;
                    }
                }
                if (b0 == '\r') {
                    memcpy(dst, "[CR]", 4U);
                    dst += 4U;
                    pos++;
                    continue;
                }
                if (b0 == 0x1BU && pos + 1U < scan_len && input[pos + 1U] == '[') {
                    size_t param_end = 0U;
                    uint8_t final_byte = 0U;
                    size_t end = hs_parse_csi_span(input, scan_len, pos + 2U, &param_end, &final_byte);
                    size_t inner_len = end - (pos + 2U);
                    if (inner_len <= 16U) {
                        char *d0 = dst;
                        memcpy(dst, "[ESC[", 5U);
                        dst += 5U;
                        bool ok = true;
                        for (size_t k = 0U; k < inner_len; ++k) {
                            uint8_t ch = input[pos + 2U + k];
                            if (fast_tbl[ch] == 0U && ch != '[' && ch != ']') {
                                *dst++ = (char)ch;
                            } else {
                                ok = false;
                                break;
                            }
                        }
                        if (ok) {
                            *dst++ = ']';
                            pos = end;
                            continue;
                        }
                        dst = d0;
                    }
                }
                /* Fall back to general writer for rare ASCII/ESC */
                w.pos = (size_t)(dst - out_buf);
                break;
            }
            /* Non-ASCII fast paths directly into dst */
            if (b0 == 0xC3U && pos + 1U < scan_len && (input[pos + 1U] & 0xC0U) == 0x80U) {
                comb_run = 0U;
                dst[0] = (char)b0;
                dst[1] = (char)input[pos + 1U];
                dst += 2U;
                pos += 2U;
                continue;
            }
            if (b0 >= 0xE5U && b0 <= 0xE9U && pos + 2U < scan_len &&
                (input[pos + 1U] & 0xC0U) == 0x80U && (input[pos + 2U] & 0xC0U) == 0x80U) {
                comb_run = 0U;
                do {
                    dst[0] = (char)input[pos];
                    dst[1] = (char)input[pos + 1U];
                    dst[2] = (char)input[pos + 2U];
                    dst += 3U;
                    pos += 3U;
                } while (dst < dst_fast_end && pos + 2U < scan_len &&
                         input[pos] >= 0xE5U && input[pos] <= 0xE9U &&
                         (input[pos + 1U] & 0xC0U) == 0x80U &&
                         (input[pos + 2U] & 0xC0U) == 0x80U);
                continue;
            }
            if (b0 == 0xE2U && pos + 2U < scan_len && input[pos + 1U] == 0x80U &&
                (input[pos + 2U] & 0xC0U) == 0x80U) {
                uint8_t b2 = input[pos + 2U];
                if (b2 == 0xAEU) { comb_run = 0U; memcpy(dst, "[RLO U+202E]", 12U); dst += 12U; pos += 3U; continue; }
                if (b2 == 0x8BU) { comb_run = 0U; memcpy(dst, "[ZWSP]", 6U); dst += 6U; pos += 3U; continue; }
                if (b2 == 0xACU) { comb_run = 0U; memcpy(dst, "[PDF U+202C]", 12U); dst += 12U; pos += 3U; continue; }
                if (b2 == 0x8DU) { comb_run = 0U; memcpy(dst, "[ZWJ]", 5U); dst += 5U; pos += 3U; continue; }
            }
            w.pos = (size_t)(dst - out_buf);
            break;
        }
        if (pos >= scan_len || dst >= dst_fast_end) {
            w.pos = (size_t)(dst - out_buf);
        }
    }

    while (pos < scan_len && !w.out_full) {
        uint8_t b0 = input[pos];

        /* Single-pass 8-byte unrolled fast copy for safe ASCII + \n + \t */
        if (fast_tbl[b0] == 0U) {
            comb_run = 0U;
            size_t avail = (w.pos + 1U < w.cap) ? (w.cap - 1U - w.pos) : 0U;
            size_t rem_in = scan_len - pos;
            size_t lim = avail < rem_in ? avail : rem_in;
            const uint8_t *p = input + pos;
            const uint8_t *p_lim = p + lim;
            char *dst = w.buf + w.pos;
            while (p + 8U <= p_lim &&
                   (fast_tbl[p[0]] | fast_tbl[p[1]] | fast_tbl[p[2]] | fast_tbl[p[3]] |
                    fast_tbl[p[4]] | fast_tbl[p[5]] | fast_tbl[p[6]] | fast_tbl[p[7]]) == 0U) {
                memcpy(dst, p, 8U);
                dst += 8U;
                p += 8U;
            }
            while (p < p_lim && fast_tbl[*p] == 0U) {
                *dst++ = (char)(*p++);
            }
            size_t copied = (size_t)(p - (input + pos));
            w.pos += copied;
            pos += copied;
            if (pos < scan_len && fast_tbl[input[pos]] == 0U) {
                w.truncated = 1;
                w.out_full = 1;
                break;
            }
            continue;
        }

        if (escape_pango_xml && b0 >= 0x20U && b0 <= 0x7EU) {
            comb_run = 0U;
            hs_w_xml_char(&w, (char)b0, 1);
            pos++;
            continue;
        }

        /* 7-bit ESC sequences */
        if (b0 == 0x1BU) {
            comb_run = 0U;
            if (pos + 1U < scan_len) {
                uint8_t b1 = input[pos + 1U];
                if (b1 == '[') {
                    size_t param_end = 0U;
                    uint8_t final_byte = 0U;
                    size_t end = hs_parse_csi_span(input, scan_len, pos + 2U, &param_end, &final_byte);
                    HS_W_LIT(&w, "[ESC[");
                    size_t inner_max = (end - (pos + 2U)) > 32U ? 32U : (end - (pos + 2U));
                    if (w.pos + inner_max + 2U < w.cap) {
                        char *dst = w.buf + w.pos;
                        bool fast_ok = true;
                        for (size_t k = 0U; k < inner_max; ++k) {
                            uint8_t ch = input[pos + 2U + k];
                            if (fast_tbl[ch] == 0U && ch != '[' && ch != ']') {
                                *dst++ = (char)ch;
                            } else {
                                fast_ok = false;
                                break;
                            }
                        }
                        if (fast_ok) {
                            *dst++ = ']';
                            w.pos = (size_t)(dst - w.buf);
                            pos = end;
                            continue;
                        }
                    }
                    for (size_t k = 0U; k < inner_max; ++k) {
                        uint8_t ch = input[pos + 2U + k];
                        if (ch >= 0x20U && ch <= 0x7EU && ch != '[' && ch != ']') {
                            hs_w_xml_char(&w, (char)ch, escape_pango_xml);
                        }
                    }
                    hs_w_char(&w, ']');
                    pos = end;
                    continue;
                } else if (b1 == ']') {
                    size_t end = hs_parse_string_esc_span(input, scan_len, pos + 2U);
                    int osc_code = hs_parse_osc_code(input, pos + 2U, end);
                    if (osc_code == 52) {
                        HS_W_LIT(&w, "[OSC52]");
                    } else if (osc_code == 8) {
                        HS_W_LIT(&w, "[OSC8]");
                    } else if (osc_code == 0 || osc_code == 1 || osc_code == 2) {
                        HS_W_LIT(&w, "[OSC-TITLE]");
                    } else {
                        HS_W_LIT(&w, "[OSC]");
                    }
                    pos = end;
                    continue;
                } else if (b1 == 'P') {
                    pos = hs_parse_string_esc_span(input, scan_len, pos + 2U);
                    HS_W_LIT(&w, "[DCS]");
                    continue;
                } else if (b1 == 'X') {
                    pos = hs_parse_string_esc_span(input, scan_len, pos + 2U);
                    HS_W_LIT(&w, "[SOS]");
                    continue;
                } else if (b1 == '^') {
                    pos = hs_parse_string_esc_span(input, scan_len, pos + 2U);
                    HS_W_LIT(&w, "[PM]");
                    continue;
                } else if (b1 == '_') {
                    pos = hs_parse_string_esc_span(input, scan_len, pos + 2U);
                    HS_W_LIT(&w, "[APC]");
                    continue;
                }
            }
            HS_W_LIT(&w, "[ESC]");
            pos++;
            continue;
        }

        if (b0 == '\r') {
            comb_run = 0U;
            HS_W_LIT(&w, "[CR]");
            pos++;
            continue;
        }

        /* Fast-path consecutive pure CJK 3-byte UTF-8 (0xE5..0xE9 -> U+5000..U+9FFF) */
        if (b0 >= 0xE5U && b0 <= 0xE9U && pos + 2U < scan_len &&
            (input[pos + 1U] & 0xC0U) == 0x80U && (input[pos + 2U] & 0xC0U) == 0x80U) {
            comb_run = 0U;
            size_t start_p = pos;
            do {
                pos += 3U;
            } while (pos + 2U < scan_len &&
                     input[pos] >= 0xE5U && input[pos] <= 0xE9U &&
                     (input[pos + 1U] & 0xC0U) == 0x80U &&
                     (input[pos + 2U] & 0xC0U) == 0x80U);
            size_t run_bytes = pos - start_p;
            size_t avail = (w.pos + 1U < w.cap) ? (w.cap - 1U - w.pos) : 0U;
            size_t whole_bytes = (run_bytes <= avail) ? run_bytes : ((avail / 3U) * 3U);
            if (whole_bytes > 0U) {
                memcpy(w.buf + w.pos, input + start_p, whole_bytes);
                w.pos += whole_bytes;
            }
            if (whole_bytes < run_bytes) {
                w.truncated = 1;
                w.out_full = 1;
                break;
            }
            continue;
        }

        /* Fast-path Latin-1 accented 2-byte UTF-8 (0xC3 0x80..0xBF -> U+00C0..U+00FF) */
        if (b0 == 0xC3U && pos + 1U < scan_len && (input[pos + 1U] & 0xC0U) == 0x80U) {
            comb_run = 0U;
            hs_w_atomic(&w, (const char *)(input + pos), 2U);
            pos += 2U;
            continue;
        }

        /* Fast-path U+200B..U+200D and U+202A..U+202E (0xE2 0x80 ...) */
        if (b0 == 0xE2U && pos + 2U < scan_len && input[pos + 1U] == 0x80U &&
            (input[pos + 2U] & 0xC0U) == 0x80U) {
            uint8_t b2 = input[pos + 2U];
            if (b2 == 0xAEU) { comb_run = 0U; HS_W_LIT(&w, "[RLO U+202E]"); pos += 3U; continue; }
            if (b2 == 0x8BU) { comb_run = 0U; HS_W_LIT(&w, "[ZWSP]"); pos += 3U; continue; }
            if (b2 == 0xACU) { comb_run = 0U; HS_W_LIT(&w, "[PDF U+202C]"); pos += 3U; continue; }
            if (b2 == 0x8DU) { comb_run = 0U; HS_W_LIT(&w, "[ZWJ]"); pos += 3U; continue; }
        }

        uint32_t cp = 0U;
        size_t adv = 1U;
        int utf8_ok = hs_decode_utf8(input, scan_len, pos, &cp, &adv);

        /* Fast-path high-frequency safe non-ASCII UTF-8 (Latin-1 accented, CJK, Kana) */
        if (utf8_ok && ((cp >= 0x4E00U && cp <= 0x9FFFU) ||
                        (cp >= 0x3040U && cp <= 0x30FFU) ||
                        (cp >= 0x00C0U && cp <= 0x00FFU))) {
            comb_run = 0U;
            hs_w_atomic(&w, (const char *)(input + pos), adv);
            pos += adv;
            continue;
        }

        if (cp <= 0x9FU) {
            /* Raw 8-bit or UTF-8 C1 escapes */
            if (cp == 0x9BU && (utf8_ok || b0 == 0x9BU)) {
                comb_run = 0U;
                size_t param_end = 0U;
                uint8_t final_byte = 0U;
                size_t end = hs_parse_csi_span(input, scan_len, pos + adv, &param_end, &final_byte);
                HS_W_LIT(&w, "[CSI-C1 ");
                size_t inner_max = (end - (pos + adv)) > 32U ? 32U : (end - (pos + adv));
                for (size_t k = 0U; k < inner_max; ++k) {
                    uint8_t ch = input[pos + adv + k];
                    if (ch >= 0x20U && ch <= 0x7EU && ch != '[' && ch != ']') {
                        hs_w_xml_char(&w, (char)ch, escape_pango_xml);
                    }
                }
                hs_w_char(&w, ']');
                pos = end;
                continue;
            }
            if (cp == 0x9DU && (utf8_ok || b0 == 0x9DU)) {
                comb_run = 0U;
                size_t end = hs_parse_string_esc_span(input, scan_len, pos + adv);
                int osc_code = hs_parse_osc_code(input, pos + adv, end);
                if (osc_code == 52) HS_W_LIT(&w, "[OSC52]");
                else if (osc_code == 8) HS_W_LIT(&w, "[OSC8]");
                else HS_W_LIT(&w, "[OSC-C1]");
                pos = end;
                continue;
            }
            if ((cp == 0x90U || cp == 0x98U || cp == 0x9EU || cp == 0x9FU) && (utf8_ok || b0 == cp)) {
                comb_run = 0U;
                pos = hs_parse_string_esc_span(input, scan_len, pos + adv);
                HS_W_LIT(&w, "[C1-STR]");
                continue;
            }
            if (cp == 0x85U && (utf8_ok || b0 == 0x85U)) {
                comb_run = 0U;
                HS_W_LIT(&w, "[NEL U+0085]");
                pos += adv;
                continue;
            }
        }

        if (!utf8_ok) {
            comb_run = 0U;
            HS_W_LIT(&w, "[0x");
            hs_w_hex(&w, (uint32_t)b0, 2);
            hs_w_char(&w, ']');
            pos++;
            continue;
        }

        if (cp <= 0x9FU) {
            if (cp >= 0x80U) {
                comb_run = 0U;
                HS_W_LIT(&w, "[C1 U+00");
                hs_w_hex(&w, cp, 2);
                hs_w_char(&w, ']');
                pos += adv;
                continue;
            }
            if (cp == '\r') {
                comb_run = 0U;
                HS_W_LIT(&w, "[CR]");
                pos += adv;
                continue;
            }
            if (cp == '\n' || cp == '\t') {
                comb_run = 0U;
                hs_w_char(&w, (char)cp);
                pos += adv;
                continue;
            }
            if (cp == 0x00U) {
                comb_run = 0U;
                HS_W_LIT(&w, "[NUL]");
                pos += adv;
                continue;
            }
            if (cp == 0x0BU) {
                comb_run = 0U;
                HS_W_LIT(&w, "[VT]");
                pos += adv;
                continue;
            }
            if (cp == 0x0CU) {
                comb_run = 0U;
                HS_W_LIT(&w, "[FF]");
                pos += adv;
                continue;
            }
            if (cp < 0x20U || cp == 0x7FU) {
                comb_run = 0U;
                HS_W_LIT(&w, "[CTRL 0x");
                hs_w_hex(&w, cp, 2);
                hs_w_char(&w, ']');
                pos += adv;
                continue;
            }
            hs_w_xml_char(&w, (char)cp, escape_pango_xml);
            pos += adv;
            continue;
        }
        if (cp == 0x2028U) {
            comb_run = 0U;
            HS_W_LIT(&w, "[LS U+2028]");
            pos += adv;
            continue;
        }
        if (cp == 0x2029U) {
            comb_run = 0U;
            HS_W_LIT(&w, "[PS U+2029]");
            pos += adv;
            continue;
        }
        if (hs_is_bidi_control(cp)) {
            comb_run = 0U;
            hs_w_bidi_badge(&w, cp);
            pos += adv;
            continue;
        }
        if (hs_is_unicode_tag(cp)) {
            comb_run = 0U;
            HS_W_LIT(&w, "[TAG U+");
            hs_w_hex(&w, cp, 5);
            hs_w_char(&w, ']');
            pos += adv;
            continue;
        }
        if (hs_is_zero_width(cp)) {
            comb_run = 0U;
            hs_w_zw_badge(&w, cp);
            pos += adv;
            continue;
        }

        /* Cap consecutive combining marks in display output to prevent HarfBuzz Zalgo DoS */
        if (hs_is_combining_mark(cp)) {
            comb_run++;
            if (comb_run > 2U) {
                HS_W_LIT(&w, "[COMB U+");
                hs_w_hex(&w, cp, 4);
                hs_w_char(&w, ']');
                pos += adv;
                continue;
            }
        } else {
            comb_run = 0U;
        }

        /* Printable ASCII (with optional Pango/XML escaping) */
        if (cp < 0x80U) {
            hs_w_xml_char(&w, (char)cp, escape_pango_xml);
            pos += adv;
            continue;
        }

        /* Valid printable non-ASCII UTF-8 bytes pass through atomically */
        hs_w_atomic(&w, (const char *)(input + pos), adv);
        pos += adv;
    }

    w.buf[w.pos] = '\0';
    if (out_truncated != NULL) {
        *out_truncated = w.truncated;
    }
    return w.pos;
}

/* ============================================================================
 * Zero-Malloc In-Place Heapsort for Benchmark Percentiles
 * ============================================================================ */
static void hs_sift_down(uint64_t *a, size_t start, size_t end) {
    size_t root = start;
    while (root * 2U + 1U <= end) {
        size_t child = root * 2U + 1U;
        size_t swap_idx = root;
        if (a[swap_idx] < a[child]) {
            swap_idx = child;
        }
        if (child + 1U <= end && a[swap_idx] < a[child + 1U]) {
            swap_idx = child + 1U;
        }
        if (swap_idx == root) {
            return;
        }
        uint64_t tmp = a[root];
        a[root] = a[swap_idx];
        a[swap_idx] = tmp;
        root = swap_idx;
    }
}

static void hs_heapsort_u64(uint64_t *a, size_t n) {
    if (n < 2U) {
        return;
    }
    for (size_t start = (n - 2U) / 2U + 1U; start > 0U; --start) {
        hs_sift_down(a, start - 1U, n - 1U);
    }
    for (size_t end = n - 1U; end > 0U; --end) {
        uint64_t tmp = a[end];
        a[end] = a[0];
        a[0] = tmp;
        hs_sift_down(a, 0U, end - 1U);
    }
}

static uint64_t hs_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0U;
    }
    return ((uint64_t)ts.tv_sec * UINT64_C(1000000000)) + (uint64_t)ts.tv_nsec;
}

int hs_bench_batch(
    const uint8_t *input,
    size_t input_len,
    char *escape_scratch,
    size_t escape_scratch_cap,
    uint32_t iterations,
    hs_bench_result_t *out_bench
) {
    if (out_bench == NULL || escape_scratch == NULL || escape_scratch_cap == 0U ||
        (input == NULL && input_len > 0U)) {
        return -1;
    }

    if (iterations == 0U) {
        iterations = 1U;
    }
    if (iterations > HS_BENCH_MAX_ITERS) {
        iterations = HS_BENCH_MAX_ITERS;
    }

    uint64_t samples[HS_BENCH_MAX_ITERS];
    hs_scan_result_t scan_res;
    uint64_t total_ns = 0U;
    int trunc = 0;

    /* Warmup pass */
    (void)hs_scan_buffer(input, input_len, &scan_res);
    (void)hs_escape_display(input, input_len, escape_scratch, escape_scratch_cap, 1, &trunc);

    for (uint32_t i = 0U; i < iterations; ++i) {
        uint64_t t0 = hs_now_ns();
        (void)hs_scan_buffer(input, input_len, &scan_res);
        (void)hs_escape_display(input, input_len, escape_scratch, escape_scratch_cap, 1, &trunc);
        uint64_t t1 = hs_now_ns();
        uint64_t dt = (t1 >= t0) ? (t1 - t0) : 0U;
        samples[i] = dt;
        total_ns += dt;
    }

    hs_heapsort_u64(samples, (size_t)iterations);

    memset(out_bench, 0, sizeof(*out_bench));
    out_bench->iterations = iterations;
    out_bench->payload_bytes = (uint32_t)(input_len > UINT32_MAX ? UINT32_MAX : input_len);
    out_bench->min_ns = samples[0];
    out_bench->max_ns = samples[iterations - 1U];
    out_bench->mean_ns = total_ns / (uint64_t)iterations;
    out_bench->p50_ns = samples[((size_t)iterations * 50U) / 100U];
    size_t p95_idx = ((size_t)iterations * 95U) / 100U;
    size_t p99_idx = ((size_t)iterations * 99U) / 100U;
    if (p95_idx >= iterations) p95_idx = iterations - 1U;
    if (p99_idx >= iterations) p99_idx = iterations - 1U;
    out_bench->p95_ns = samples[p95_idx];
    out_bench->p99_ns = samples[p99_idx];

    hs_secure_zero(&scan_res, sizeof(scan_res));
    hs_secure_zero(escape_scratch, escape_scratch_cap);
    return 0;
}
