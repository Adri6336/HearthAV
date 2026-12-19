/*
 * HearthWall Pillar C — Zero-Decryption Protocol Coherence & Cryptographic DPI Engine
 * (HearthAV Research Branch 3, Cycle 4: Hypotheses H5 & H6)
 *
 * Self-contained C11 implementation:
 *   - Zero external libraries (no OpenSSL, no libm, no pthread).
 *   - Fixed slab <= 12 MiB; ZERO malloc/free on all inspection hot paths.
 *   - Compiles cleanly under:
 *       gcc -O3 -std=c11 -Wall -Wextra -Werror -fPIC -shared hw_proto_dpi.c -o libhw_proto.so
 *     and with -fsanitize=address,undefined.
 */

#define _POSIX_C_SOURCE 200809L

#include "hw_proto_dpi.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

/* =========================================================================
 * Byte-Order, Hashing & Self-Contained Math Helpers (Zero libm)
 * ========================================================================= */

static inline uint16_t hw_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t hw_be24(const uint8_t *p) {
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | (uint32_t)p[2];
}

static inline uint32_t hw_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static inline uint64_t hw_be64(const uint8_t *p) {
    return ((uint64_t)hw_be32(p) << 32) | (uint64_t)hw_be32(p + 4);
}

static inline void hw_put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFU);
}

static inline void hw_put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static inline void hw_put_be64(uint8_t *p, uint64_t v) {
    hw_put_be32(p, (uint32_t)(v >> 32));
    hw_put_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFULL));
}

static inline uint32_t hw_rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32U - n));
}

static inline uint64_t hw_rotl64(uint64_t x, unsigned n) {
    return (x << n) | (x >> (64U - n));
}

static inline uint8_t hw_ascii_lower(uint8_t c) {
    if (c >= 'A' && c <= 'Z') {
        return (uint8_t)(c + ('a' - 'A'));
    }
    return c;
}

static inline int hw_is_alnum(uint8_t c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z');
}

/* Accurate self-contained log2(x) for x > 0 without libm */
static double hw_log2_f64(double x) {
    if (x <= 0.0) {
        return 0.0;
    }
    uint64_t bits = 0;
    memcpy(&bits, &x, sizeof(bits));
    int exp = (int)((bits >> 52) & 0x7FFULL) - 1023;
    bits = (bits & 0x000FFFFFFFFFFFFFULL) | (1023ULL << 52);
    double m = 1.0;
    memcpy(&m, &bits, sizeof(m));
    double t = (m - 1.0) / (m + 1.0);
    double t2 = t * t;
    double term = t;
    double sum = term;
    term *= t2; sum += term * (1.0 / 3.0);
    term *= t2; sum += term * (1.0 / 5.0);
    term *= t2; sum += term * (1.0 / 7.0);
    term *= t2; sum += term * (1.0 / 9.0);
    term *= t2; sum += term * (1.0 / 11.0);
    double ln_m = 2.0 * sum;
    return (double)exp + ln_m * 1.44269504088896340736;
}

static double hw_ln_f64(double x) {
    return hw_log2_f64(x) * 0.69314718055994530942;
}

/* Keyed SipHash-2-4 for hash-flood-resistant internal tables */
static inline void hw_sipround(uint64_t *v0, uint64_t *v1, uint64_t *v2, uint64_t *v3) {
    *v0 += *v1; *v1 = hw_rotl64(*v1, 13); *v1 ^= *v0; *v0 = hw_rotl64(*v0, 32);
    *v2 += *v3; *v3 = hw_rotl64(*v3, 16); *v3 ^= *v2;
    *v0 += *v3; *v3 = hw_rotl64(*v3, 21); *v3 ^= *v0;
    *v2 += *v1; *v1 = hw_rotl64(*v1, 17); *v1 ^= *v2; *v2 = hw_rotl64(*v2, 32);
}

static uint64_t hw_siphash24_internal(uint64_t k0, uint64_t k1, const uint8_t *in, size_t inlen) {
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;
    const uint8_t *end = in + (inlen - (inlen & 7U));
    uint64_t b = ((uint64_t)inlen) << 56;

    for (; in != end; in += 8) {
        uint64_t m = ((uint64_t)in[0])       | ((uint64_t)in[1] << 8)  |
                     ((uint64_t)in[2] << 16) | ((uint64_t)in[3] << 24) |
                     ((uint64_t)in[4] << 32) | ((uint64_t)in[5] << 40) |
                     ((uint64_t)in[6] << 48) | ((uint64_t)in[7] << 56);
        v3 ^= m;
        hw_sipround(&v0, &v1, &v2, &v3);
        hw_sipround(&v0, &v1, &v2, &v3);
        v0 ^= m;
    }

    switch (inlen & 7U) {
        case 7: b |= ((uint64_t)in[6]) << 48; /* fallthrough */
        case 6: b |= ((uint64_t)in[5]) << 40; /* fallthrough */
        case 5: b |= ((uint64_t)in[4]) << 32; /* fallthrough */
        case 4: b |= ((uint64_t)in[3]) << 24; /* fallthrough */
        case 3: b |= ((uint64_t)in[2]) << 16; /* fallthrough */
        case 2: b |= ((uint64_t)in[1]) << 8;  /* fallthrough */
        case 1: b |= ((uint64_t)in[0]);       /* fallthrough */
        case 0: break;
    }

    v3 ^= b;
    hw_sipround(&v0, &v1, &v2, &v3);
    hw_sipround(&v0, &v1, &v2, &v3);
    v0 ^= b;
    v2 ^= 0xffULL;
    hw_sipround(&v0, &v1, &v2, &v3);
    hw_sipround(&v0, &v1, &v2, &v3);
    hw_sipround(&v0, &v1, &v2, &v3);
    hw_sipround(&v0, &v1, &v2, &v3);
    return v0 ^ v1 ^ v2 ^ v3;
}

static uint64_t hw_hash_lower_str(uint64_t k0, uint64_t k1, const char *s, size_t len) {
    uint8_t tmp[256];
    if (len > sizeof(tmp)) {
        len = sizeof(tmp);
    }
    while (len > 0 && s[len - 1] == '.') {
        len--;
    }
    for (size_t i = 0; i < len; i++) {
        tmp[i] = hw_ascii_lower((uint8_t)s[i]);
    }
    return hw_siphash24_internal(k0, k1, tmp, len);
}

static void hw_bytes_to_hex(const uint8_t *in, size_t nbytes, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < nbytes; i++) {
        out[i * 2]     = hex[(in[i] >> 4) & 0x0FU];
        out[i * 2 + 1] = hex[in[i] & 0x0FU];
    }
    out[nbytes * 2] = '\0';
}

static int hw_strcasecmp_n(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        uint8_t ca = hw_ascii_lower((uint8_t)a[i]);
        uint8_t cb = hw_ascii_lower((uint8_t)b[i]);
        if (ca != cb) {
            return (int)ca - (int)cb;
        }
        if (ca == 0) {
            return 0;
        }
    }
    return 0;
}

/* =========================================================================
 * Section 1: Self-Contained Crypto Primitives
 *   - SHA-256 (FIPS 180-4)
 *   - HMAC-SHA256 (RFC 2104 / RFC 4231)
 *   - HKDF-Extract / HKDF-Expand / HKDF-Expand-Label (RFC 5869 / RFC 8446)
 *   - AES-128 (FIPS 197)
 *   - AES-128-GCM (NIST SP 800-38D, 4-bit Shoup GHASH + CTR)
 * ========================================================================= */

typedef struct hw_sha256_ctx {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  buf[64];
    size_t   buflen;
} hw_sha256_ctx_t;

static const uint32_t HW_SHA256_K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static void hw_sha256_transform(hw_sha256_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = hw_be32(block + (size_t)i * 4U);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = hw_rotr32(w[i - 15], 7) ^ hw_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = hw_rotr32(w[i - 2], 17) ^ hw_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (int i = 0; i < 64; i++) {
        uint32_t S1 = hw_rotr32(e, 6) ^ hw_rotr32(e, 11) ^ hw_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + HW_SHA256_K[i] + w[i];
        uint32_t S0 = hw_rotr32(a, 2) ^ hw_rotr32(a, 13) ^ hw_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static void hw_sha256_init(hw_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
    ctx->bitlen = 0;
    ctx->buflen = 0;
}

static void hw_sha256_update(hw_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (!data || len == 0) {
        return;
    }
    ctx->bitlen += (uint64_t)len * 8ULL;
    size_t idx = 0;
    if (ctx->buflen > 0) {
        size_t need = 64U - ctx->buflen;
        size_t take = len < need ? len : need;
        memcpy(ctx->buf + ctx->buflen, data, take);
        ctx->buflen += take;
        idx += take;
        if (ctx->buflen == 64U) {
            hw_sha256_transform(ctx, ctx->buf);
            ctx->buflen = 0;
        }
    }
    while (idx + 64U <= len) {
        hw_sha256_transform(ctx, data + idx);
        idx += 64U;
    }
    if (idx < len) {
        ctx->buflen = len - idx;
        memcpy(ctx->buf, data + idx, ctx->buflen);
    }
}

static void hw_sha256_final(hw_sha256_ctx_t *ctx, uint8_t out32[32]) {
    size_t i = ctx->buflen;
    ctx->buf[i++] = 0x80U;
    if (i > 56U) {
        memset(ctx->buf + i, 0, 64U - i);
        hw_sha256_transform(ctx, ctx->buf);
        i = 0;
    }
    memset(ctx->buf + i, 0, 56U - i);
    hw_put_be64(ctx->buf + 56, ctx->bitlen);
    hw_sha256_transform(ctx, ctx->buf);
    for (int j = 0; j < 8; j++) {
        hw_put_be32(out32 + (size_t)j * 4U, ctx->state[j]);
    }
}

void hw_sha256(const uint8_t *data, size_t len, uint8_t out32[32]) {
    hw_sha256_ctx_t ctx;
    hw_sha256_init(&ctx);
    hw_sha256_update(&ctx, data, len);
    hw_sha256_final(&ctx, out32);
}

void hw_hmac_sha256(const uint8_t *key, size_t key_len,
                    const uint8_t *data, size_t data_len,
                    uint8_t out32[32]) {
    uint8_t kblock[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[32];

    memset(kblock, 0, sizeof(kblock));
    if (key && key_len > 0) {
        if (key_len > 64U) {
            hw_sha256(key, key_len, kblock);
        } else {
            memcpy(kblock, key, key_len);
        }
    }
    for (int i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(kblock[i] ^ 0x36U);
        opad[i] = (uint8_t)(kblock[i] ^ 0x5cU);
    }

    hw_sha256_ctx_t ctx;
    hw_sha256_init(&ctx);
    hw_sha256_update(&ctx, ipad, 64U);
    hw_sha256_update(&ctx, data, data_len);
    hw_sha256_final(&ctx, inner);

    hw_sha256_init(&ctx);
    hw_sha256_update(&ctx, opad, 64U);
    hw_sha256_update(&ctx, inner, 32U);
    hw_sha256_final(&ctx, out32);
}

void hw_hkdf_extract(const uint8_t *salt, size_t salt_len,
                     const uint8_t *ikm, size_t ikm_len,
                     uint8_t prk32[32]) {
    static const uint8_t zero_salt[32] = {0};
    if (!salt || salt_len == 0) {
        hw_hmac_sha256(zero_salt, 32U, ikm, ikm_len, prk32);
    } else {
        hw_hmac_sha256(salt, salt_len, ikm, ikm_len, prk32);
    }
}

int hw_hkdf_expand(const uint8_t prk32[32],
                   const uint8_t *info, size_t info_len,
                   uint8_t *okm, size_t okm_len) {
    if (!prk32 || !okm || okm_len > 255U * 32U) {
        return -1;
    }
    if (okm_len == 0) {
        return 0;
    }
    uint8_t t[32];
    uint8_t inbuf[32 + 512 + 1];
    if (info_len > 512U) {
        return -1;
    }
    size_t n = (okm_len + 31U) / 32U;
    size_t pos = 0;
    for (size_t i = 1; i <= n; i++) {
        size_t len = 0;
        if (i > 1U) {
            memcpy(inbuf, t, 32U);
            len = 32U;
        }
        if (info && info_len > 0) {
            memcpy(inbuf + len, info, info_len);
            len += info_len;
        }
        inbuf[len++] = (uint8_t)i;
        hw_hmac_sha256(prk32, 32U, inbuf, len, t);
        size_t copy = (okm_len - pos < 32U) ? (okm_len - pos) : 32U;
        memcpy(okm + pos, t, copy);
        pos += copy;
    }
    return 0;
}

int hw_hkdf_expand_label(const uint8_t secret32[32],
                         const char *label, size_t label_len,
                         const uint8_t *context, size_t context_len,
                         uint8_t *out, size_t out_len) {
    if (!secret32 || !label || !out || out_len > 65535U ||
        label_len > 240U || context_len > 255U) {
        return -1;
    }
    uint8_t hkdf_label[2 + 1 + 6 + 240 + 1 + 255];
    size_t p = 0;
    hw_put_be16(hkdf_label + p, (uint16_t)out_len);
    p += 2;
    hkdf_label[p++] = (uint8_t)(6U + label_len);
    memcpy(hkdf_label + p, "tls13 ", 6U);
    p += 6;
    if (label_len > 0) {
        memcpy(hkdf_label + p, label, label_len);
        p += label_len;
    }
    hkdf_label[p++] = (uint8_t)context_len;
    if (context && context_len > 0) {
        memcpy(hkdf_label + p, context, context_len);
        p += context_len;
    }
    return hw_hkdf_expand(secret32, hkdf_label, p, out, out_len);
}

/* =========================================================================
 * AES-128 (FIPS 197) + AES-128-GCM (NIST SP 800-38D, 4-bit Shoup GHASH)
 * ========================================================================= */

static const uint8_t HW_AES_SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint32_t HW_AES_TE0[256] = {
    0xc66363a5U, 0xf87c7c84U, 0xee777799U, 0xf67b7b8dU, 0xfff2f20dU, 0xd66b6bbdU, 0xde6f6fb1U, 0x91c5c554U,
    0x60303050U, 0x02010103U, 0xce6767a9U, 0x562b2b7dU, 0xe7fefe19U, 0xb5d7d762U, 0x4dababe6U, 0xec76769aU,
    0x8fcaca45U, 0x1f82829dU, 0x89c9c940U, 0xfa7d7d87U, 0xeffafa15U, 0xb25959ebU, 0x8e4747c9U, 0xfbf0f00bU,
    0x41adadecU, 0xb3d4d467U, 0x5fa2a2fdU, 0x45afafeaU, 0x239c9cbfU, 0x53a4a4f7U, 0xe4727296U, 0x9bc0c05bU,
    0x75b7b7c2U, 0xe1fdfd1cU, 0x3d9393aeU, 0x4c26266aU, 0x6c36365aU, 0x7e3f3f41U, 0xf5f7f702U, 0x83cccc4fU,
    0x6834345cU, 0x51a5a5f4U, 0xd1e5e534U, 0xf9f1f108U, 0xe2717193U, 0xabd8d873U, 0x62313153U, 0x2a15153fU,
    0x0804040cU, 0x95c7c752U, 0x46232365U, 0x9dc3c35eU, 0x30181828U, 0x379696a1U, 0x0a05050fU, 0x2f9a9ab5U,
    0x0e070709U, 0x24121236U, 0x1b80809bU, 0xdfe2e23dU, 0xcdebeb26U, 0x4e272769U, 0x7fb2b2cdU, 0xea75759fU,
    0x1209091bU, 0x1d83839eU, 0x582c2c74U, 0x341a1a2eU, 0x361b1b2dU, 0xdc6e6eb2U, 0xb45a5aeeU, 0x5ba0a0fbU,
    0xa45252f6U, 0x763b3b4dU, 0xb7d6d661U, 0x7db3b3ceU, 0x5229297bU, 0xdde3e33eU, 0x5e2f2f71U, 0x13848497U,
    0xa65353f5U, 0xb9d1d168U, 0x00000000U, 0xc1eded2cU, 0x40202060U, 0xe3fcfc1fU, 0x79b1b1c8U, 0xb65b5bedU,
    0xd46a6abeU, 0x8dcbcb46U, 0x67bebed9U, 0x7239394bU, 0x944a4adeU, 0x984c4cd4U, 0xb05858e8U, 0x85cfcf4aU,
    0xbbd0d06bU, 0xc5efef2aU, 0x4faaaae5U, 0xedfbfb16U, 0x864343c5U, 0x9a4d4dd7U, 0x66333355U, 0x11858594U,
    0x8a4545cfU, 0xe9f9f910U, 0x04020206U, 0xfe7f7f81U, 0xa05050f0U, 0x783c3c44U, 0x259f9fbaU, 0x4ba8a8e3U,
    0xa25151f3U, 0x5da3a3feU, 0x804040c0U, 0x058f8f8aU, 0x3f9292adU, 0x219d9dbcU, 0x70383848U, 0xf1f5f504U,
    0x63bcbcdfU, 0x77b6b6c1U, 0xafdada75U, 0x42212163U, 0x20101030U, 0xe5ffff1aU, 0xfdf3f30eU, 0xbfd2d26dU,
    0x81cdcd4cU, 0x180c0c14U, 0x26131335U, 0xc3ecec2fU, 0xbe5f5fe1U, 0x359797a2U, 0x884444ccU, 0x2e171739U,
    0x93c4c457U, 0x55a7a7f2U, 0xfc7e7e82U, 0x7a3d3d47U, 0xc86464acU, 0xba5d5de7U, 0x3219192bU, 0xe6737395U,
    0xc06060a0U, 0x19818198U, 0x9e4f4fd1U, 0xa3dcdc7fU, 0x44222266U, 0x542a2a7eU, 0x3b9090abU, 0x0b888883U,
    0x8c4646caU, 0xc7eeee29U, 0x6bb8b8d3U, 0x2814143cU, 0xa7dede79U, 0xbc5e5ee2U, 0x160b0b1dU, 0xaddbdb76U,
    0xdbe0e03bU, 0x64323256U, 0x743a3a4eU, 0x140a0a1eU, 0x924949dbU, 0x0c06060aU, 0x4824246cU, 0xb85c5ce4U,
    0x9fc2c25dU, 0xbdd3d36eU, 0x43acacefU, 0xc46262a6U, 0x399191a8U, 0x319595a4U, 0xd3e4e437U, 0xf279798bU,
    0xd5e7e732U, 0x8bc8c843U, 0x6e373759U, 0xda6d6db7U, 0x018d8d8cU, 0xb1d5d564U, 0x9c4e4ed2U, 0x49a9a9e0U,
    0xd86c6cb4U, 0xac5656faU, 0xf3f4f407U, 0xcfeaea25U, 0xca6565afU, 0xf47a7a8eU, 0x47aeaee9U, 0x10080818U,
    0x6fbabad5U, 0xf0787888U, 0x4a25256fU, 0x5c2e2e72U, 0x381c1c24U, 0x57a6a6f1U, 0x73b4b4c7U, 0x97c6c651U,
    0xcbe8e823U, 0xa1dddd7cU, 0xe874749cU, 0x3e1f1f21U, 0x964b4bddU, 0x61bdbddcU, 0x0d8b8b86U, 0x0f8a8a85U,
    0xe0707090U, 0x7c3e3e42U, 0x71b5b5c4U, 0xcc6666aaU, 0x904848d8U, 0x06030305U, 0xf7f6f601U, 0x1c0e0e12U,
    0xc26161a3U, 0x6a35355fU, 0xae5757f9U, 0x69b9b9d0U, 0x17868691U, 0x99c1c158U, 0x3a1d1d27U, 0x279e9eb9U,
    0xd9e1e138U, 0xebf8f813U, 0x2b9898b3U, 0x22111133U, 0xd26969bbU, 0xa9d9d970U, 0x078e8e89U, 0x339494a7U,
    0x2d9b9bb6U, 0x3c1e1e22U, 0x15878792U, 0xc9e9e920U, 0x87cece49U, 0xaa5555ffU, 0x50282878U, 0xa5dfdf7aU,
    0x038c8c8fU, 0x59a1a1f8U, 0x09898980U, 0x1a0d0d17U, 0x65bfbfdaU, 0xd7e6e631U, 0x844242c6U, 0xd06868b8U,
    0x824141c3U, 0x299999b0U, 0x5a2d2d77U, 0x1e0f0f11U, 0x7bb0b0cbU, 0xa85454fcU, 0x6dbbbbd6U, 0x2c16163aU
};

typedef struct hw_aes128_ctx {
    uint32_t rk[44]; /* 11 round keys * 4 words */
} hw_aes128_ctx_t;

static void hw_aes128_set_key(hw_aes128_ctx_t *ctx, const uint8_t key16[16]) {
    static const uint32_t rcon[10] = {
        0x01000000U, 0x02000000U, 0x04000000U, 0x08000000U, 0x10000000U,
        0x20000000U, 0x40000000U, 0x80000000U, 0x1b000000U, 0x36000000U
    };
    uint32_t *rk = ctx->rk;
    rk[0] = hw_be32(key16 + 0);
    rk[1] = hw_be32(key16 + 4);
    rk[2] = hw_be32(key16 + 8);
    rk[3] = hw_be32(key16 + 12);
    for (int i = 0; i < 10; i++) {
        uint32_t tmp = rk[3];
        rk[4] = rk[0] ^
                ((uint32_t)HW_AES_SBOX[(tmp >> 16) & 0xFFU] << 24) ^
                ((uint32_t)HW_AES_SBOX[(tmp >> 8)  & 0xFFU] << 16) ^
                ((uint32_t)HW_AES_SBOX[tmp & 0xFFU]         << 8)  ^
                ((uint32_t)HW_AES_SBOX[(tmp >> 24) & 0xFFU])       ^
                rcon[i];
        rk[5] = rk[1] ^ rk[4];
        rk[6] = rk[2] ^ rk[5];
        rk[7] = rk[3] ^ rk[6];
        rk += 4;
    }
}

#define HW_AES_ROUND(d0, d1, d2, d3, s0, s1, s2, s3, rk) do { \
    d0 = HW_AES_TE0[(s0 >> 24) & 0xFFU] ^ \
         hw_rotr32(HW_AES_TE0[(s1 >> 16) & 0xFFU], 8) ^ \
         hw_rotr32(HW_AES_TE0[(s2 >> 8)  & 0xFFU], 16) ^ \
         hw_rotr32(HW_AES_TE0[s3 & 0xFFU], 24) ^ (rk)[0]; \
    d1 = HW_AES_TE0[(s1 >> 24) & 0xFFU] ^ \
         hw_rotr32(HW_AES_TE0[(s2 >> 16) & 0xFFU], 8) ^ \
         hw_rotr32(HW_AES_TE0[(s3 >> 8)  & 0xFFU], 16) ^ \
         hw_rotr32(HW_AES_TE0[s0 & 0xFFU], 24) ^ (rk)[1]; \
    d2 = HW_AES_TE0[(s2 >> 24) & 0xFFU] ^ \
         hw_rotr32(HW_AES_TE0[(s3 >> 16) & 0xFFU], 8) ^ \
         hw_rotr32(HW_AES_TE0[(s0 >> 8)  & 0xFFU], 16) ^ \
         hw_rotr32(HW_AES_TE0[s1 & 0xFFU], 24) ^ (rk)[2]; \
    d3 = HW_AES_TE0[(s3 >> 24) & 0xFFU] ^ \
         hw_rotr32(HW_AES_TE0[(s0 >> 16) & 0xFFU], 8) ^ \
         hw_rotr32(HW_AES_TE0[(s1 >> 8)  & 0xFFU], 16) ^ \
         hw_rotr32(HW_AES_TE0[s2 & 0xFFU], 24) ^ (rk)[3]; \
} while (0)

static void hw_aes128_encrypt_block(const hw_aes128_ctx_t *ctx,
                                    const uint8_t in16[16],
                                    uint8_t out16[16]) {
    const uint32_t *rk = ctx->rk;
    uint32_t s0 = hw_be32(in16 + 0)  ^ rk[0];
    uint32_t s1 = hw_be32(in16 + 4)  ^ rk[1];
    uint32_t s2 = hw_be32(in16 + 8)  ^ rk[2];
    uint32_t s3 = hw_be32(in16 + 12) ^ rk[3];
    uint32_t t0, t1, t2, t3;

    HW_AES_ROUND(t0, t1, t2, t3, s0, s1, s2, s3, rk + 4);
    HW_AES_ROUND(s0, s1, s2, s3, t0, t1, t2, t3, rk + 8);
    HW_AES_ROUND(t0, t1, t2, t3, s0, s1, s2, s3, rk + 12);
    HW_AES_ROUND(s0, s1, s2, s3, t0, t1, t2, t3, rk + 16);
    HW_AES_ROUND(t0, t1, t2, t3, s0, s1, s2, s3, rk + 20);
    HW_AES_ROUND(s0, s1, s2, s3, t0, t1, t2, t3, rk + 24);
    HW_AES_ROUND(t0, t1, t2, t3, s0, s1, s2, s3, rk + 28);
    HW_AES_ROUND(s0, s1, s2, s3, t0, t1, t2, t3, rk + 32);
    HW_AES_ROUND(t0, t1, t2, t3, s0, s1, s2, s3, rk + 36);

    /* Final round (S-box only, no MixColumns) */
    s0 = ((uint32_t)HW_AES_SBOX[(t0 >> 24) & 0xFFU] << 24) ^
         ((uint32_t)HW_AES_SBOX[(t1 >> 16) & 0xFFU] << 16) ^
         ((uint32_t)HW_AES_SBOX[(t2 >> 8)  & 0xFFU] << 8)  ^
         ((uint32_t)HW_AES_SBOX[t3 & 0xFFU])               ^ rk[40];
    s1 = ((uint32_t)HW_AES_SBOX[(t1 >> 24) & 0xFFU] << 24) ^
         ((uint32_t)HW_AES_SBOX[(t2 >> 16) & 0xFFU] << 16) ^
         ((uint32_t)HW_AES_SBOX[(t3 >> 8)  & 0xFFU] << 8)  ^
         ((uint32_t)HW_AES_SBOX[t0 & 0xFFU])               ^ rk[41];
    s2 = ((uint32_t)HW_AES_SBOX[(t2 >> 24) & 0xFFU] << 24) ^
         ((uint32_t)HW_AES_SBOX[(t3 >> 16) & 0xFFU] << 16) ^
         ((uint32_t)HW_AES_SBOX[(t0 >> 8)  & 0xFFU] << 8)  ^
         ((uint32_t)HW_AES_SBOX[t1 & 0xFFU])               ^ rk[42];
    s3 = ((uint32_t)HW_AES_SBOX[(t3 >> 24) & 0xFFU] << 24) ^
         ((uint32_t)HW_AES_SBOX[(t0 >> 16) & 0xFFU] << 16) ^
         ((uint32_t)HW_AES_SBOX[(t1 >> 8)  & 0xFFU] << 8)  ^
         ((uint32_t)HW_AES_SBOX[t2 & 0xFFU])               ^ rk[43];

    hw_put_be32(out16 + 0,  s0);
    hw_put_be32(out16 + 4,  s1);
    hw_put_be32(out16 + 8,  s2);
    hw_put_be32(out16 + 12, s3);
}
#undef HW_AES_ROUND

void hw_aes128_ecb_encrypt(const uint8_t key16[16],
                           const uint8_t in16[16],
                           uint8_t out16[16]) {
    hw_aes128_ctx_t ctx;
    hw_aes128_set_key(&ctx, key16);
    hw_aes128_encrypt_block(&ctx, in16, out16);
}

/* 4-bit Shoup GHASH over GF(2^128) */
typedef struct hw_ghash_ctx {
    uint64_t m_hi[16];
    uint64_t m_lo[16];
} hw_ghash_ctx_t;

static void hw_ghash_init(hw_ghash_ctx_t *g, const uint8_t h16[16]) {
    uint64_t hi = hw_be64(h16);
    uint64_t lo = hw_be64(h16 + 8);
    g->m_hi[0] = 0; g->m_lo[0] = 0;
    g->m_hi[8] = hi; g->m_lo[8] = lo;

    /* Compute M[4] = x*H, M[2] = x^2*H, M[1] = x^3*H */
    for (int idx = 4; idx >= 1; idx >>= 1) {
        uint64_t lsb = lo & 1ULL;
        lo = (lo >> 1) | (hi << 63);
        hi >>= 1;
        if (lsb) {
            hi ^= 0xe100000000000000ULL;
        }
        g->m_hi[idx] = hi;
        g->m_lo[idx] = lo;
    }

    for (int i = 2; i < 16; i <<= 1) {
        for (int j = 1; j < i; j++) {
            g->m_hi[i + j] = g->m_hi[i] ^ g->m_hi[j];
            g->m_lo[i + j] = g->m_lo[i] ^ g->m_lo[j];
        }
    }
}

static void hw_ghash_mul(const hw_ghash_ctx_t *g, uint8_t y[16]) {
    static const uint64_t r64[16] = {
        0x0000000000000000ULL, 0x1c20000000000000ULL,
        0x3840000000000000ULL, 0x2460000000000000ULL,
        0x7080000000000000ULL, 0x6ca0000000000000ULL,
        0x48c0000000000000ULL, 0x54e0000000000000ULL,
        0xe100000000000000ULL, 0xfd20000000000000ULL,
        0xd940000000000000ULL, 0xc560000000000000ULL,
        0x9180000000000000ULL, 0x8da0000000000000ULL,
        0xa9c0000000000000ULL, 0xb5e0000000000000ULL
    };
    uint64_t z_hi = 0;
    uint64_t z_lo = 0;

    for (int i = 15; i >= 0; i--) {
        uint8_t byte = y[i];
        uint8_t lo_nib = byte & 0x0FU;
        uint8_t hi_nib = (uint8_t)(byte >> 4);

        uint64_t rem = z_lo & 0x0FULL;
        z_lo = (z_lo >> 4) | (z_hi << 60);
        z_hi = (z_hi >> 4) ^ r64[rem] ^ g->m_hi[lo_nib];
        z_lo ^= g->m_lo[lo_nib];

        rem = z_lo & 0x0FULL;
        z_lo = (z_lo >> 4) | (z_hi << 60);
        z_hi = (z_hi >> 4) ^ r64[rem] ^ g->m_hi[hi_nib];
        z_lo ^= g->m_lo[hi_nib];
    }

    hw_put_be64(y, z_hi);
    hw_put_be64(y + 8, z_lo);
}

static void hw_ghash_update(const hw_ghash_ctx_t *g, uint8_t y[16],
                            const uint8_t *data, size_t len) {
    size_t pos = 0;
    while (pos + 16U <= len) {
        for (int i = 0; i < 16; i++) {
            y[i] ^= data[pos + (size_t)i];
        }
        hw_ghash_mul(g, y);
        pos += 16U;
    }
    if (pos < len) {
        size_t rem = len - pos;
        for (size_t i = 0; i < rem; i++) {
            y[i] ^= data[pos + i];
        }
        hw_ghash_mul(g, y);
    }
}

static void hw_gcm_compute_tag(const hw_aes128_ctx_t *aes,
                               const hw_ghash_ctx_t *g,
                               const uint8_t j0[16],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *ct, size_t ct_len,
                               uint8_t tag16[16]) {
    uint8_t y[16];
    memset(y, 0, sizeof(y));
    if (aad && aad_len > 0) {
        hw_ghash_update(g, y, aad, aad_len);
    }
    if (ct && ct_len > 0) {
        hw_ghash_update(g, y, ct, ct_len);
    }
    uint8_t lenblk[16];
    hw_put_be64(lenblk, (uint64_t)aad_len * 8ULL);
    hw_put_be64(lenblk + 8, (uint64_t)ct_len * 8ULL);
    hw_ghash_update(g, y, lenblk, 16U);

    uint8_t s[16];
    hw_aes128_encrypt_block(aes, j0, s);
    for (int i = 0; i < 16; i++) {
        tag16[i] = (uint8_t)(y[i] ^ s[i]);
    }
}

static void hw_gcm_ctr_xor(const hw_aes128_ctx_t *aes,
                           const uint8_t j0[16],
                           const uint8_t *in, size_t len,
                           uint8_t *out) {
    uint8_t ctr[16];
    uint8_t ks[16];
    memcpy(ctr, j0, 16U);
    uint32_t c = hw_be32(ctr + 12);
    size_t pos = 0;
    while (pos < len) {
        c += 1U;
        hw_put_be32(ctr + 12, c);
        hw_aes128_encrypt_block(aes, ctr, ks);
        size_t take = (len - pos < 16U) ? (len - pos) : 16U;
        for (size_t i = 0; i < take; i++) {
            out[pos + i] = (uint8_t)(in[pos + i] ^ ks[i]);
        }
        pos += take;
    }
}

int hw_aes128_gcm_encrypt(const uint8_t key16[16],
                          const uint8_t nonce12[12],
                          const uint8_t *aad, size_t aad_len,
                          const uint8_t *pt, size_t pt_len,
                          uint8_t *ct_out,
                          uint8_t tag16[16]) {
    if (!key16 || !nonce12 || !tag16 || (pt_len > 0 && (!pt || !ct_out))) {
        return -1;
    }
    hw_aes128_ctx_t aes;
    hw_aes128_set_key(&aes, key16);

    uint8_t zero16[16] = {0};
    uint8_t h[16];
    hw_aes128_encrypt_block(&aes, zero16, h);
    hw_ghash_ctx_t g;
    hw_ghash_init(&g, h);

    uint8_t j0[16];
    memcpy(j0, nonce12, 12U);
    j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;

    if (pt_len > 0) {
        hw_gcm_ctr_xor(&aes, j0, pt, pt_len, ct_out);
    }
    hw_gcm_compute_tag(&aes, &g, j0, aad, aad_len, ct_out, pt_len, tag16);
    return 0;
}

int hw_aes128_gcm_decrypt(const uint8_t key16[16],
                          const uint8_t nonce12[12],
                          const uint8_t *aad, size_t aad_len,
                          const uint8_t *ct, size_t ct_len,
                          const uint8_t tag16[16],
                          uint8_t *pt_out) {
    if (!key16 || !nonce12 || !tag16 || (ct_len > 0 && (!ct || !pt_out))) {
        return -1;
    }
    hw_aes128_ctx_t aes;
    hw_aes128_set_key(&aes, key16);

    uint8_t zero16[16] = {0};
    uint8_t h[16];
    hw_aes128_encrypt_block(&aes, zero16, h);
    hw_ghash_ctx_t g;
    hw_ghash_init(&g, h);

    uint8_t j0[16];
    memcpy(j0, nonce12, 12U);
    j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;

    uint8_t expected[16];
    hw_gcm_compute_tag(&aes, &g, j0, aad, aad_len, ct, ct_len, expected);

    /* Constant-time 16-byte tag verification */
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) {
        diff |= (uint8_t)(expected[i] ^ tag16[i]);
    }
    if (diff != 0) {
        if (pt_out && ct_len > 0) {
            memset(pt_out, 0, ct_len);
        }
        return -1;
    }

    if (ct_len > 0) {
        hw_gcm_ctr_xor(&aes, j0, ct, ct_len, pt_out);
    }
    return 0;
}

/* =========================================================================
 * Section 2: RFC 9000 / 9001 / 9369 QUIC v1 & v2 Initial Unprotection
 * ========================================================================= */

static int hw_quic_read_varint(const uint8_t *buf, size_t len, size_t *pos, uint64_t *val) {
    if (*pos >= len) {
        return -1;
    }
    uint8_t b0 = buf[*pos];
    unsigned prefix = (unsigned)(b0 >> 6);
    size_t vlen = (size_t)1U << prefix;
    if (*pos + vlen > len) {
        return -1;
    }
    uint64_t v = (uint64_t)(b0 & 0x3FU);
    for (size_t i = 1; i < vlen; i++) {
        v = (v << 8) | (uint64_t)buf[*pos + i];
    }
    *pos += vlen;
    *val = v;
    return 0;
}

static void hw_hmac_prehashed_label(const hw_sha256_ctx_t *ipad_ctx,
                                    const hw_sha256_ctx_t *opad_ctx,
                                    const char *label, size_t label_len,
                                    uint8_t *out, size_t out_len) {
    uint8_t hkdf_label[64];
    size_t p = 0;
    hw_put_be16(hkdf_label + p, (uint16_t)out_len); p += 2;
    hkdf_label[p++] = (uint8_t)(6U + label_len);
    memcpy(hkdf_label + p, "tls13 ", 6U); p += 6;
    memcpy(hkdf_label + p, label, label_len); p += label_len;
    hkdf_label[p++] = 0U; /* empty context */
    hkdf_label[p++] = 1U; /* HKDF counter = 1 (out_len <= 32) */

    hw_sha256_ctx_t c = *ipad_ctx;
    hw_sha256_update(&c, hkdf_label, p);
    uint8_t inner[32], full[32];
    hw_sha256_final(&c, inner);

    c = *opad_ctx;
    hw_sha256_update(&c, inner, 32U);
    hw_sha256_final(&c, full);
    memcpy(out, full, out_len);
}

int hw_quic_derive_initial_keys(uint32_t quic_version,
                                const uint8_t *dcid, size_t dcid_len,
                                uint8_t is_server,
                                uint8_t key16[16],
                                uint8_t iv12[12],
                                uint8_t hp16[16]) {
    static const uint8_t salt_v1[20] = {
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
        0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a
    };
    static const uint8_t salt_v2[20] = {
        0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
        0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9
    };

    const uint8_t *salt = NULL;
    const char *l_key = NULL;
    const char *l_iv  = NULL;
    const char *l_hp  = NULL;
    size_t lk = 0, li = 0, lh = 0;

    if (quic_version == HW_QUIC_VERSION_1) {
        salt  = salt_v1;
        l_key = "quic key"; lk = 8U;
        l_iv  = "quic iv";  li = 7U;
        l_hp  = "quic hp";  lh = 7U;
    } else if (quic_version == HW_QUIC_VERSION_2) {
        salt  = salt_v2;
        l_key = "quicv2 key"; lk = 10U;
        l_iv  = "quicv2 iv";  li = 9U;
        l_hp  = "quicv2 hp";  lh = 9U;
    } else {
        return -1;
    }

    if (!key16 || !iv12 || !hp16 || dcid_len > 20U || (dcid_len > 0 && !dcid)) {
        return -1;
    }

    uint8_t initial_secret[32];
    uint8_t dir_secret[32];
    hw_hkdf_extract(salt, 20U, dcid, dcid_len, initial_secret);

    const char *dir_label = is_server ? "server in" : "client in";
    if (hw_hkdf_expand_label(initial_secret, dir_label, 9U, NULL, 0U, dir_secret, 32U) != 0) {
        return -1;
    }

    /* Pre-hash ipad and opad of dir_secret once (saves 4 SHA-256 block transforms) */
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 32; i++) {
        ipad[i] = (uint8_t)(dir_secret[i] ^ 0x36U);
        opad[i] = (uint8_t)(dir_secret[i] ^ 0x5cU);
    }
    memset(ipad + 32, 0x36, 32U);
    memset(opad + 32, 0x5c, 32U);

    hw_sha256_ctx_t ipad_ctx, opad_ctx;
    hw_sha256_init(&ipad_ctx);
    hw_sha256_update(&ipad_ctx, ipad, 64U);
    hw_sha256_init(&opad_ctx);
    hw_sha256_update(&opad_ctx, opad, 64U);

    hw_hmac_prehashed_label(&ipad_ctx, &opad_ctx, l_key, lk, key16, 16U);
    hw_hmac_prehashed_label(&ipad_ctx, &opad_ctx, l_iv,  li, iv12,  12U);
    hw_hmac_prehashed_label(&ipad_ctx, &opad_ctx, l_hp,  lh, hp16,  16U);
    return 0;
}

int hw_quic_unprotect_initial(const uint8_t *pkt, size_t pkt_len,
                              uint8_t is_server,
                              hw_quic_initial_out_t *out) {
    if (!pkt || !out || pkt_len < 28U) {
        return -1;
    }
    /* Zero only metadata header (avoid wasting cycles zeroing 2048B plaintext buffer) */
    memset(out, 0, offsetof(hw_quic_initial_out_t, plaintext));

    /* Long Header Form=1, Fixed=1 */
    uint8_t first = pkt[0];
    if ((first & 0xC0U) != 0xC0U) {
        return -1;
    }
    uint32_t ver = hw_be32(pkt + 1);
    uint8_t ptype = (uint8_t)((first & 0x30U) >> 4);
    if (ver == HW_QUIC_VERSION_1) {
        if (ptype != 0x00U) {
            return -1;
        }
    } else if (ver == HW_QUIC_VERSION_2) {
        if (ptype != 0x01U) {
            return -1;
        }
    } else {
        return -1;
    }

    size_t pos = 5U;
    if (pos >= pkt_len) {
        return -1;
    }
    uint8_t dcid_len = pkt[pos++];
    if (dcid_len > 20U || pos + dcid_len >= pkt_len) {
        return -1;
    }
    const uint8_t *dcid = pkt + pos;
    pos += dcid_len;

    uint8_t scid_len = pkt[pos++];
    if (scid_len > 20U || pos + scid_len >= pkt_len) {
        return -1;
    }
    const uint8_t *scid = pkt + pos;
    pos += scid_len;

    /* Token */
    uint64_t tok_len = 0;
    if (hw_quic_read_varint(pkt, pkt_len, &pos, &tok_len) != 0) {
        return -1;
    }
    if (tok_len > pkt_len - pos) {
        return -1;
    }
    pos += (size_t)tok_len;

    /* Payload Length (includes PN + ciphertext + 16-byte GCM tag) */
    uint64_t payload_len = 0;
    if (hw_quic_read_varint(pkt, pkt_len, &pos, &payload_len) != 0) {
        return -1;
    }
    size_t pn_offset = pos;
    if (payload_len < 20U || payload_len > pkt_len - pn_offset) {
        return -1;
    }
    size_t pkt_end = pn_offset + (size_t)payload_len;
    if (pn_offset + 4U + 16U > pkt_end) {
        return -1;
    }

    /* Derive initial keys */
    uint8_t key[16], iv[12], hp[16];
    if (hw_quic_derive_initial_keys(ver, dcid, dcid_len, is_server, key, iv, hp) != 0) {
        return -1;
    }

    /* Header protection removal */
    uint8_t mask[16];
    hw_aes128_ecb_encrypt(hp, pkt + pn_offset + 4U, mask);

    uint8_t unprot_first = (uint8_t)(first ^ (mask[0] & 0x0FU));
    uint8_t pn_len = (uint8_t)((unprot_first & 0x03U) + 1U);
    if (pn_offset + pn_len + 16U > pkt_end) {
        return -1;
    }

    /* Build unprotected AAD header */
    uint8_t aad[256];
    size_t aad_len = pn_offset + pn_len;
    if (aad_len > sizeof(aad)) {
        return -1;
    }
    memcpy(aad, pkt, aad_len);
    aad[0] = unprot_first;
    uint32_t pn = 0;
    for (uint8_t i = 0; i < pn_len; i++) {
        uint8_t b = (uint8_t)(pkt[pn_offset + i] ^ mask[1U + i]);
        aad[pn_offset + i] = b;
        pn = (pn << 8) | (uint32_t)b;
    }

    /* Construct 12-byte AEAD nonce = IV XOR left-zero-padded PN */
    uint8_t nonce[12];
    memcpy(nonce, iv, 12U);
    nonce[8]  ^= (uint8_t)((pn >> 24) & 0xFFU);
    nonce[9]  ^= (uint8_t)((pn >> 16) & 0xFFU);
    nonce[10] ^= (uint8_t)((pn >> 8)  & 0xFFU);
    nonce[11] ^= (uint8_t)(pn & 0xFFU);

    size_t ct_len = pkt_end - aad_len - 16U;
    if (ct_len > sizeof(out->plaintext)) {
        return -1;
    }
    const uint8_t *ct  = pkt + aad_len;
    const uint8_t *tag = pkt + aad_len + ct_len;

    if (hw_aes128_gcm_decrypt(key, nonce, aad, aad_len, ct, ct_len, tag, out->plaintext) != 0) {
        return -2; /* Auth tag failure */
    }

    out->version = ver;
    out->pn = pn;
    out->pn_len = pn_len;
    out->dcid_len = dcid_len;
    out->scid_len = scid_len;
    out->unprotected_first = unprot_first;
    if (dcid_len > 0) {
        memcpy(out->dcid, dcid, dcid_len);
    }
    if (scid_len > 0) {
        memcpy(out->scid, scid, scid_len);
    }
    out->pkt_consumed = (uint32_t)pkt_end;
    out->plaintext_len = (uint32_t)ct_len;
    return 0;
}

/* =========================================================================
 * Section 3: Fixed-Slab Engine Data Structures (<= 12 MiB Hard Cap)
 * ========================================================================= */

#define HW_FLOW_BUCKETS         256U
#define HW_FLOW_WAYS            4U
#define HW_FLOW_TOTAL           (HW_FLOW_BUCKETS * HW_FLOW_WAYS) /* 1,024 concurrent taps */

#define HW_DNS_IP_BUCKETS       1024U
#define HW_DNS_IP_WAYS          4U
#define HW_DNS_IP_TOTAL         (HW_DNS_IP_BUCKETS * HW_DNS_IP_WAYS) /* 4,096 IP RRsets */
#define HW_DNS_MAX_ALIASES      8U

#define HW_DNS_CNAME_BUCKETS    256U
#define HW_DNS_CNAME_WAYS       4U
#define HW_DNS_CNAME_TOTAL      (HW_DNS_CNAME_BUCKETS * HW_DNS_CNAME_WAYS)

#define HW_DNS_TUN_BUCKETS      512U
#define HW_DNS_TUN_WAYS         4U
#define HW_DNS_TUN_TOTAL        (HW_DNS_TUN_BUCKETS * HW_DNS_TUN_WAYS) /* 2,048 windows */

#define HW_DNS_PROC_BUCKETS     128U
#define HW_DNS_PROC_WAYS        4U
#define HW_DNS_PROC_TOTAL       (HW_DNS_PROC_BUCKETS * HW_DNS_PROC_WAYS) /* 512 per-proc DGA windows */

#define HW_MAX_RESOLVERS        16U
#define HW_MAX_SSH_PORTS        16U
#define HW_MAX_JA4_PINS_PER_BIN 4U
#define HW_MAX_CUSTOM_DOH       16U

enum hw_tap_mode {
    HW_TAP_MODE_UNKNOWN   = 0,
    HW_TAP_MODE_TLS       = 1,
    HW_TAP_MODE_SSH       = 2,
    HW_TAP_MODE_QUIC      = 3,
    HW_TAP_MODE_HTTP      = 4,
    HW_TAP_MODE_DNS_TCP   = 5,
    HW_TAP_MODE_RAW_WATCH = 6,
};

typedef struct hw_flow_meta {
    uint64_t flow_id;
    uint64_t last_seen_ns;
    uint32_t seen_wire;
    uint32_t quic_version;
    uint16_t record_left;
    uint16_t hs_len;
    uint16_t hs_target;
    uint16_t quic_max_end;
    uint16_t ssh_banner_len;
    uint8_t  record_hdr[5];
    uint8_t  record_hdr_len;
    uint8_t  mode;
    uint8_t  done;
    uint8_t  dir;
    uint8_t  ssh_banner_done;
    uint8_t  pad[4];
} hw_flow_meta_t; /* 48 bytes -> 4 ways = 192 bytes (3 contiguous cache lines!) */

typedef struct hw_flow_buf {
    uint8_t quic_bitmap[HW_PROTO_TLS_WIRE_LIMIT / 8U]; /* 512 bytes */
    uint8_t buf[HW_PROTO_TLS_WIRE_LIMIT];              /* 4096 bytes */
} hw_flow_buf_t;

typedef struct hw_dns_alias_bind {
    uint64_t domain_hash;
    uint64_t parent_hash;
    uint64_t apex_hash;
    uint64_t expiry_ns;
    uint8_t  is_cname;
    uint8_t  qtype;
    uint8_t  pad[6];
} hw_dns_alias_bind_t;

typedef struct hw_dns_ip_entry {
    uint64_t ip_hash;
    uint64_t last_seen_ns;
    uint8_t  ip[16];
    uint8_t  family;
    uint8_t  count;
    uint8_t  pad[6];
    hw_dns_alias_bind_t aliases[HW_DNS_MAX_ALIASES];
} hw_dns_ip_entry_t;

typedef struct hw_dns_cname_entry {
    uint64_t alias_hash;
    uint64_t target_hash;
    uint64_t parent_hash;
    uint64_t apex_hash;
    uint64_t expiry_ns;
} hw_dns_cname_entry_t;

typedef struct hw_dns_tun_entry {
    uint64_t key_hash;
    uint64_t apex_hash;
    uint64_t win_start_ns;
    uint64_t last_seen_ns;
    uint32_t query_count;
    uint32_t nxdomain_count;
    uint32_t high_ent_count;
    uint32_t long_qname_count;
    uint32_t encoded_label_count;
    uint32_t txt_null_count;
    uint32_t null_qtype_count;
    uint32_t txt_null_resp_bytes;
    uint32_t query_bytes_sum;
    uint32_t resp_bytes_sum;
    float    entropy_sum;
    float    max_entropy;
    uint16_t max_label_len;
    uint16_t max_sub_len;
    uint64_t sub_bitmap[8]; /* 512-bit linear counting unique subdomain sketch */
} hw_dns_tun_entry_t;

typedef struct hw_dns_proc_dga {
    uint64_t proc_id;
    uint64_t win_start_ns;
    uint64_t last_seen_ns;
    uint32_t query_count;
    uint32_t nxdomain_count;
    uint32_t high_ent_nxd_count;
    uint32_t pad0;
    uint64_t nxd_apex_bitmap[8]; /* 512-bit unique NXDOMAIN apex sketch per process */
} hw_dns_proc_dga_t;

typedef struct hw_resolver_entry {
    uint8_t ip[16];
    uint8_t family;
    uint8_t active;
    uint8_t pad[6];
} hw_resolver_entry_t;

struct hw_proto_engine {
    uint64_t seed_lo;
    uint64_t seed_hi;
    uint32_t cfg_flags;
    uint32_t resolver_count;
    uint32_t ssh_port_count;
    uint32_t custom_doh_count;

    hw_resolver_entry_t resolvers[HW_MAX_RESOLVERS];
    uint16_t ssh_ports[HW_MAX_SSH_PORTS];
    uint64_t custom_doh_hashes[HW_MAX_CUSTOM_DOH];
    char     ja4_pins[HW_BIN_COUNT][HW_MAX_JA4_PINS_PER_BIN][48];
    uint8_t  ja4_pin_counts[HW_BIN_COUNT];

    hw_proto_stats_t stats;

    hw_flow_meta_t       flow_meta[HW_FLOW_TOTAL];
    hw_dns_ip_entry_t    dns_ips[HW_DNS_IP_TOTAL];
    hw_dns_cname_entry_t dns_cnames[HW_DNS_CNAME_TOTAL];
    hw_dns_tun_entry_t   dns_tuns[HW_DNS_TUN_TOTAL];
    hw_dns_proc_dga_t    dns_proc_dga[HW_DNS_PROC_TOTAL];
    hw_flow_buf_t        flow_bufs[HW_FLOW_TOTAL];
};

_Static_assert(sizeof(struct hw_proto_engine) <= HW_PROTO_SLAB_MAX_BYTES,
               "hw_proto_engine exceeds 12 MiB fixed-slab budget");

/* =========================================================================
 * Section 4: IP Classification, DoH/Resolver Matching & Apex Extraction
 * ========================================================================= */

static int hw_ip_equal(const uint8_t a[16], uint8_t fam_a, const uint8_t b[16], uint8_t fam_b) {
    if (fam_a != fam_b) {
        return 0;
    }
    if (fam_a == HW_AF_INET) {
        return memcmp(a, b, 4U) == 0;
    }
    return memcmp(a, b, 16U) == 0;
}

static uint64_t hw_hash_ip(uint64_t k0, uint64_t k1, const uint8_t ip[16], uint8_t family) {
    uint8_t buf[17];
    memset(buf, 0, sizeof(buf));
    buf[0] = family;
    if (family == HW_AF_INET) {
        memcpy(buf + 1, ip, 4U);
    } else {
        memcpy(buf + 1, ip, 16U);
    }
    return hw_siphash24_internal(k0, k1, buf, sizeof(buf));
}

/* Exempt loopback, RFC1918, link-local, CGNAT/Tailscale, ULA, multicast from bare-IP check */
static int hw_ip_is_exempt_direct(const uint8_t ip[16], uint8_t family) {
    if (family == HW_AF_INET) {
        uint8_t a = ip[0], b = ip[1];
        if (a == 127U) return 1;                             /* Loopback */
        if (a == 10U) return 1;                              /* RFC1918 10/8 */
        if (a == 172U && (b >= 16U && b <= 31U)) return 1;   /* RFC1918 172.16/12 */
        if (a == 192U && b == 168U) return 1;                /* RFC1918 192.168/16 */
        if (a == 169U && b == 254U) return 1;                /* Link-local */
        if (a == 100U && (b >= 64U && b <= 127U)) return 1;  /* CGNAT / Tailscale */
        if (a == 0U || a >= 224U) return 1;                  /* Unspec / Multicast */
        return 0;
    }
    if (family == HW_AF_INET6) {
        static const uint8_t lo6[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
        static const uint8_t unspec6[16] = {0};
        if (memcmp(ip, lo6, 16U) == 0 || memcmp(ip, unspec6, 16U) == 0) return 1;
        if ((ip[0] & 0xFEU) == 0xFCU) return 1;              /* ULA fc00::/7 */
        if (ip[0] == 0xFEU && (ip[1] & 0xC0U) == 0x80U) return 1; /* fe80::/10 */
        if (ip[0] == 0xFFU) return 1;                        /* Multicast */
        return 0;
    }
    return 0;
}

static int hw_bin_is_exempt_direct_ip(uint8_t bin_profile) {
    return bin_profile == HW_BIN_VPN ||
           bin_profile == HW_BIN_GAME_P2P ||
           bin_profile == HW_BIN_CONTAINER;
}

static int hw_is_configured_resolver(const hw_proto_engine_t *eng,
                                     const uint8_t ip[16], uint8_t family) {
    if (eng->resolver_count == 0) {
        return 1; /* No explicit allowlist -> HW_BIN_RESOLVER allowed to reach resolvers */
    }
    for (uint32_t i = 0; i < eng->resolver_count; i++) {
        if (eng->resolvers[i].active &&
            hw_ip_equal(eng->resolvers[i].ip, eng->resolvers[i].family, ip, family)) {
            return 1;
        }
    }
    return 0;
}

static int hw_is_ssh_port(const hw_proto_engine_t *eng, uint16_t port) {
    for (uint32_t i = 0; i < eng->ssh_port_count; i++) {
        if (eng->ssh_ports[i] == port) {
            return 1;
        }
    }
    return 0;
}

static int hw_is_known_doh_ip(const uint8_t ip[16], uint8_t family) {
    if (family == HW_AF_INET) {
        static const uint8_t doh4[][4] = {
            {8, 8, 8, 8},         {8, 8, 4, 4},         /* Google */
            {1, 1, 1, 1},         {1, 0, 0, 1},         /* Cloudflare */
            {104, 16, 248, 249},  {104, 16, 249, 249},  /* Cloudflare Mozilla DoH */
            {9, 9, 9, 9},         {149, 112, 112, 112}, /* Quad9 */
            {208, 67, 222, 222},  {208, 67, 220, 220},  /* OpenDNS */
            {94, 140, 14, 14},    {94, 140, 15, 15},    /* AdGuard */
            {45, 90, 28, 0},      {45, 90, 30, 0},      /* NextDNS */
            {194, 242, 2, 2},     {194, 242, 2, 3},     /* Mullvad */
            {76, 76, 2, 0},       {76, 76, 10, 0},      /* ControlD */
            {130, 59, 31, 248},   {116, 202, 176, 26},  /* Switch.ch / LibreDNS */
            {185, 222, 222, 222}, {45, 11, 45, 11},     /* DNS.SB */
        };
        for (size_t i = 0; i < sizeof(doh4) / sizeof(doh4[0]); i++) {
            if (memcmp(ip, doh4[i], 4U) == 0) {
                return 1;
            }
        }
        return 0;
    }
    if (family == HW_AF_INET6) {
        static const uint8_t doh6[][16] = {
            {0x20,0x01,0x48,0x60,0x48,0x60,0,0,0,0,0,0,0,0,0x88,0x88},
            {0x20,0x01,0x48,0x60,0x48,0x60,0,0,0,0,0,0,0,0,0x88,0x44},
            {0x26,0x06,0x47,0x00,0x47,0x00,0,0,0,0,0,0,0,0,0x11,0x11},
            {0x26,0x06,0x47,0x00,0x47,0x00,0,0,0,0,0,0,0,0,0x10,0x01},
            {0x26,0x20,0x00,0xfe,0,0,0,0,0,0,0,0,0,0,0x00,0xfe},
            {0x26,0x20,0x00,0xfe,0,0,0,0,0,0,0,0,0,0,0x00,0x09},
        };
        for (size_t i = 0; i < sizeof(doh6) / sizeof(doh6[0]); i++) {
            if (memcmp(ip, doh6[i], 16U) == 0) {
                return 1;
            }
        }
    }
    return 0;
}

static int hw_domain_ends_with_len(const char *dom, size_t dlen, const char *suf, size_t slen) {
    if (dlen < slen) {
        return 0;
    }
    if (slen > 0 && hw_ascii_lower((uint8_t)dom[dlen - 1U]) != (uint8_t)suf[slen - 1U]) {
        return 0;
    }
    if (dlen == slen) {
        return hw_strcasecmp_n(dom, suf, slen) == 0;
    }
    if (dom[dlen - slen - 1U] == '.' &&
        hw_strcasecmp_n(dom + dlen - slen, suf, slen) == 0) {
        return 1;
    }
    return 0;
}

static int hw_domain_ends_with(const char *dom, size_t dlen, const char *suf) {
    return hw_domain_ends_with_len(dom, dlen, suf, strlen(suf));
}

typedef struct hw_str_lit {
    const char *s;
    size_t      len;
} hw_str_lit_t;

#define HW_LIT(x) { (x), sizeof(x) - 1U }

static int hw_is_known_doh_sni(const hw_proto_engine_t *eng, const char *sni) {
    if (!sni || sni[0] == '\0') {
        return 0;
    }
    size_t dlen = strlen(sni);
    while (dlen > 0 && sni[dlen - 1] == '.') {
        dlen--;
    }
    static const hw_str_lit_t doh_domains[] = {
        HW_LIT("dns.google"),
        HW_LIT("dns.google.com"),
        HW_LIT("cloudflare-dns.com"),
        HW_LIT("mozilla.cloudflare-dns.com"),
        HW_LIT("one.one.one.one"),
        HW_LIT("dns.quad9.net"),
        HW_LIT("dns9.quad9.net"),
        HW_LIT("quad9.net"),
        HW_LIT("doh.opendns.com"),
        HW_LIT("dns.nextdns.io"),
        HW_LIT("doh.cleanbrowsing.org"),
        HW_LIT("dns.adguard.com"),
        HW_LIT("dns.adguard-dns.com"),
        HW_LIT("doh.dns.sb"),
        HW_LIT("dns.sb"),
        HW_LIT("dns.alidns.com"),
        HW_LIT("doh.pub"),
        HW_LIT("doh.mullvad.net"),
        HW_LIT("dns.mullvad.net"),
        HW_LIT("freedns.controld.com"),
        HW_LIT("dns.controld.com"),
        HW_LIT("dns.switch.ch"),
        HW_LIT("doh.libredns.gr"),
        HW_LIT("doh.applied-privacy.net"),
        HW_LIT("dns.digitale-gesellschaft.ch"),
        HW_LIT("dns0.eu"),
        HW_LIT("wikimedia-dns.org"),
        HW_LIT("doh.ffmuc.net"),
        HW_LIT("dns.twnic.tw"),
        HW_LIT("doh.tiar.app"),
    };
    for (size_t i = 0; i < sizeof(doh_domains) / sizeof(doh_domains[0]); i++) {
        if (hw_domain_ends_with_len(sni, dlen, doh_domains[i].s, doh_domains[i].len)) {
            return 1;
        }
    }
    /* Explicit DoH subdomain label prefix (e.g., doh.custom-provider.tld) */
    if (dlen > 4U && hw_strcasecmp_n(sni, "doh.", 4U) == 0) {
        return 1;
    }
    if (eng->custom_doh_count > 0) {
        uint64_t h = hw_hash_lower_str(eng->seed_lo, eng->seed_hi, sni, dlen);
        for (uint32_t i = 0; i < eng->custom_doh_count; i++) {
            if (eng->custom_doh_hashes[i] == h) {
                return 1;
            }
        }
    }
    return 0;
}

static int hw_doh_allowed_for_profile(const hw_proto_engine_t *eng,
                                      uint8_t bin_profile,
                                      const uint8_t ip[16], uint8_t family) {
    if (bin_profile == HW_BIN_RESOLVER) {
        return hw_is_configured_resolver(eng, ip, family);
    }
    if ((eng->cfg_flags & HW_PROTO_CFG_ALLOW_BROWSER_DOH) &&
        (bin_profile == HW_BIN_FIREFOX || bin_profile == HW_BIN_CHROME)) {
        return 1;
    }
    return 0;
}

/* Extract apex (eTLD+1) and parent domain pointers within lowercased name */
static void hw_extract_domain_parts(const char *name, size_t len,
                                    const char **parent_out, size_t *parent_len,
                                    const char **apex_out, size_t *apex_len) {
    while (len > 0 && name[len - 1] == '.') {
        len--;
    }
    /* Find dot positions */
    size_t dots[64];
    size_t ndots = 0;
    for (size_t i = 0; i < len && ndots < 64U; i++) {
        if (name[i] == '.') {
            dots[ndots++] = i;
        }
    }

    if (ndots == 0) {
        *parent_out = name; *parent_len = len;
        *apex_out   = name; *apex_len   = len;
        return;
    }

    /* Check common 2-level public & multi-tenant cloud/CDN suffixes (PSL ICANN + Private) */
    int two_level_psl = 0;
    int three_level_psl = 0;
    if (ndots >= 3U) {
        const char *suf3 = name + dots[ndots - 3U] + 1U;
        size_t slen3 = len - (dots[ndots - 3U] + 1U);
        static const hw_str_lit_t psl3[] = {
            HW_LIT("s3.amazonaws.com"), HW_LIT("storage.googleapis.com"),
            HW_LIT("blob.core.windows.net"), HW_LIT("execute-api.amazonaws.com")
        };
        for (size_t i = 0; i < sizeof(psl3) / sizeof(psl3[0]); i++) {
            if (psl3[i].len == slen3 && hw_strcasecmp_n(suf3, psl3[i].s, slen3) == 0) {
                three_level_psl = 1;
                break;
            }
        }
    }
    if (!three_level_psl && ndots >= 2U) {
        const char *suf = name + dots[ndots - 2U] + 1U;
        size_t slen = len - (dots[ndots - 2U] + 1U);
        static const hw_str_lit_t psl2[] = {
            HW_LIT("co.uk"), HW_LIT("org.uk"), HW_LIT("ac.uk"), HW_LIT("gov.uk"),
            HW_LIT("com.au"), HW_LIT("net.au"), HW_LIT("org.au"), HW_LIT("co.jp"),
            HW_LIT("ne.jp"), HW_LIT("or.jp"), HW_LIT("com.br"), HW_LIT("co.nz"),
            HW_LIT("co.za"), HW_LIT("co.in"), HW_LIT("com.cn"), HW_LIT("com.sg"),
            /* Multi-tenant cloud / CDN / PaaS suffixes (prevent cross-tenant SNI fronting!) */
            HW_LIT("cloudfront.net"), HW_LIT("amazonaws.com"), HW_LIT("github.io"),
            HW_LIT("githubusercontent.com"), HW_LIT("appspot.com"), HW_LIT("workers.dev"),
            HW_LIT("pages.dev"), HW_LIT("azurewebsites.net"), HW_LIT("herokuapp.com"),
            HW_LIT("netlify.app"), HW_LIT("vercel.app"), HW_LIT("firebaseapp.com"),
            HW_LIT("web.app"), HW_LIT("fly.dev"), HW_LIT("fastly.net"),
            HW_LIT("akamaiedge.net"), HW_LIT("edgekey.net"), HW_LIT("r2.dev"),
            HW_LIT("ondigitalocean.app"), HW_LIT("onrender.com"), HW_LIT("cloudapp.net"),
            HW_LIT("azureedge.net"), HW_LIT("edgecastcdn.net")
        };
        for (size_t i = 0; i < sizeof(psl2) / sizeof(psl2[0]); i++) {
            if (psl2[i].len == slen &&
                hw_ascii_lower((uint8_t)suf[0]) == (uint8_t)psl2[i].s[0] &&
                hw_strcasecmp_n(suf, psl2[i].s, slen) == 0) {
                two_level_psl = 1;
                break;
            }
        }
    }

    size_t apex_dot_idx = three_level_psl ? 4U : (two_level_psl ? 3U : 2U);
    if (ndots >= apex_dot_idx) {
        size_t pos = dots[ndots - apex_dot_idx] + 1U;
        *apex_out = name + pos;
        *apex_len = len - pos;
    } else {
        *apex_out = name;
        *apex_len = len;
    }

    /* Parent is everything after the first dot, unless that would be a bare TLD/PSL */
    if (ndots >= apex_dot_idx) {
        size_t pos = dots[0] + 1U;
        *parent_out = name + pos;
        *parent_len = len - pos;
    } else {
        *parent_out = *apex_out;
        *parent_len = *apex_len;
    }
}

/* =========================================================================
 * Section 5: CNAME-Aware DNS RRset / TTL Binding Cache
 * ========================================================================= */

static void hw_dns_cname_insert(hw_proto_engine_t *eng,
                                const char *alias, size_t alen,
                                const char *target, size_t tlen,
                                uint64_t expiry_ns) {
    uint64_t ah = hw_hash_lower_str(eng->seed_lo, eng->seed_hi, alias, alen);
    uint64_t th = hw_hash_lower_str(eng->seed_lo, eng->seed_hi, target, tlen);
    const char *p_str = NULL, *a_str = NULL;
    size_t p_len = 0, a_len = 0;
    hw_extract_domain_parts(alias, alen, &p_str, &p_len, &a_str, &a_len);
    uint64_t ph = hw_hash_lower_str(eng->seed_lo, eng->seed_hi, p_str, p_len);
    uint64_t xh = hw_hash_lower_str(eng->seed_lo, eng->seed_hi, a_str, a_len);

    uint32_t bucket = (uint32_t)(ah & (HW_DNS_CNAME_BUCKETS - 1U));
    hw_dns_cname_entry_t *base = &eng->dns_cnames[bucket * HW_DNS_CNAME_WAYS];
    hw_dns_cname_entry_t *victim = &base[0];
    uint64_t oldest_exp = UINT64_MAX;

    for (uint32_t w = 0; w < HW_DNS_CNAME_WAYS; w++) {
        if (base[w].alias_hash == ah) {
            victim = &base[w];
            break;
        }
        if (base[w].expiry_ns < oldest_exp) {
            oldest_exp = base[w].expiry_ns;
            victim = &base[w];
        }
    }
    victim->alias_hash = ah;
    victim->target_hash = th;
    victim->parent_hash = ph;
    victim->apex_hash = xh;
    victim->expiry_ns = expiry_ns;
}

static void hw_dns_ip_bind_hash(hw_proto_engine_t *eng,
                                const uint8_t ip[16], uint8_t family,
                                uint64_t dom_h, uint64_t par_h, uint64_t apex_h,
                                uint64_t now_ns, uint64_t expiry_ns,
                                uint8_t is_cname, uint8_t qtype) {
    uint64_t iph = hw_hash_ip(eng->seed_lo, eng->seed_hi, ip, family);
    uint32_t bucket = (uint32_t)(iph & (HW_DNS_IP_BUCKETS - 1U));
    hw_dns_ip_entry_t *base = &eng->dns_ips[bucket * HW_DNS_IP_WAYS];

    hw_dns_ip_entry_t *slot = NULL;
    hw_dns_ip_entry_t *lru = &base[0];
    uint64_t oldest = UINT64_MAX;

    for (uint32_t w = 0; w < HW_DNS_IP_WAYS; w++) {
        if (base[w].count > 0 && base[w].ip_hash == iph &&
            hw_ip_equal(base[w].ip, base[w].family, ip, family)) {
            slot = &base[w];
            break;
        }
        if (base[w].count == 0) {
            lru = &base[w];
            oldest = 0;
        } else if (base[w].last_seen_ns < oldest) {
            oldest = base[w].last_seen_ns;
            lru = &base[w];
        }
    }

    if (!slot) {
        slot = lru;
        memset(slot, 0, sizeof(*slot));
        slot->ip_hash = iph;
        slot->family = family;
        memcpy(slot->ip, ip, (family == HW_AF_INET) ? 4U : 16U);
    }
    slot->last_seen_ns = now_ns;

    /* Update existing domain binding or insert into free/expired/oldest alias slot */
    int target_idx = -1;
    uint64_t min_exp = UINT64_MAX;
    int oldest_idx = 0;

    for (uint32_t i = 0; i < slot->count && i < HW_DNS_MAX_ALIASES; i++) {
        if (slot->aliases[i].domain_hash == dom_h) {
            target_idx = (int)i;
            break;
        }
        if (slot->aliases[i].expiry_ns < now_ns && target_idx < 0) {
            target_idx = (int)i;
        }
        if (slot->aliases[i].expiry_ns < min_exp) {
            min_exp = slot->aliases[i].expiry_ns;
            oldest_idx = (int)i;
        }
    }

    if (target_idx < 0) {
        if (slot->count < HW_DNS_MAX_ALIASES) {
            target_idx = (int)slot->count++;
        } else {
            target_idx = oldest_idx;
        }
    }

    slot->aliases[target_idx].domain_hash = dom_h;
    slot->aliases[target_idx].parent_hash = par_h;
    slot->aliases[target_idx].apex_hash   = apex_h;
    slot->aliases[target_idx].expiry_ns   = expiry_ns;
    slot->aliases[target_idx].is_cname    = is_cname;
    slot->aliases[target_idx].qtype       = qtype;
    eng->stats.dns_rrset_bindings++;
}

static void hw_dns_ip_bind_name(hw_proto_engine_t *eng,
                                const uint8_t ip[16], uint8_t family,
                                const char *name, size_t nlen,
                                uint64_t now_ns, uint64_t expiry_ns,
                                uint8_t is_cname, uint8_t qtype) {
    while (nlen > 0 && name[nlen - 1] == '.') {
        nlen--;
    }
    if (nlen == 0) {
        return;
    }
    uint64_t dh = hw_hash_lower_str(eng->seed_lo, eng->seed_hi, name, nlen);
    const char *p_str = NULL, *a_str = NULL;
    size_t p_len = 0, a_len = 0;
    hw_extract_domain_parts(name, nlen, &p_str, &p_len, &a_str, &a_len);
    uint64_t ph = hw_hash_lower_str(eng->seed_lo, eng->seed_hi, p_str, p_len);
    uint64_t xh = hw_hash_lower_str(eng->seed_lo, eng->seed_hi, a_str, a_len);
    hw_dns_ip_bind_hash(eng, ip, family, dh, ph, xh, now_ns, expiry_ns, is_cname, qtype);
}

/* Lookup result: 1=exact/CNAME match, 2=apex/wildcard match, 0=no active binding, -1=bound but SNI mismatch */
static int hw_dns_lookup_internal(const hw_proto_engine_t *eng,
                                  const uint8_t ip[16], uint8_t family,
                                  const char *sni, uint64_t now_ns,
                                  int *was_cname) {
    if (was_cname) {
        *was_cname = 0;
    }
    uint64_t iph = hw_hash_ip(eng->seed_lo, eng->seed_hi, ip, family);
    uint32_t bucket = (uint32_t)(iph & (HW_DNS_IP_BUCKETS - 1U));
    const hw_dns_ip_entry_t *base = &eng->dns_ips[bucket * HW_DNS_IP_WAYS];

    const hw_dns_ip_entry_t *slot = NULL;
    for (uint32_t w = 0; w < HW_DNS_IP_WAYS; w++) {
        if (base[w].count > 0 && base[w].ip_hash == iph &&
            hw_ip_equal(base[w].ip, base[w].family, ip, family)) {
            slot = &base[w];
            break;
        }
    }
    if (!slot) {
        return 0;
    }

    int any_active = 0;
    for (uint32_t i = 0; i < slot->count && i < HW_DNS_MAX_ALIASES; i++) {
        if (slot->aliases[i].expiry_ns >= now_ns) {
            any_active = 1;
            break;
        }
    }
    if (!any_active) {
        return 0; /* All bindings expired */
    }
    if (!sni || sni[0] == '\0') {
        return 1; /* IP has an active DNS binding (caller checks SNI presence separately) */
    }

    size_t slen = strlen(sni);
    while (slen > 0 && sni[slen - 1] == '.') {
        slen--;
    }
    uint64_t sni_h = hw_hash_lower_str(eng->seed_lo, eng->seed_hi, sni, slen);
    const char *p_str = NULL, *a_str = NULL;
    size_t p_len = 0, a_len = 0;
    hw_extract_domain_parts(sni, slen, &p_str, &p_len, &a_str, &a_len);
    uint64_t sni_par_h  = hw_hash_lower_str(eng->seed_lo, eng->seed_hi, p_str, p_len);
    uint64_t sni_apex_h = hw_hash_lower_str(eng->seed_lo, eng->seed_hi, a_str, a_len);

    /* Pass 1: exact domain or CNAME alias match */
    for (uint32_t i = 0; i < slot->count && i < HW_DNS_MAX_ALIASES; i++) {
        const hw_dns_alias_bind_t *b = &slot->aliases[i];
        if (b->expiry_ns < now_ns) {
            continue;
        }
        if (b->domain_hash == sni_h) {
            if (was_cname) {
                *was_cname = b->is_cname ? 1 : 0;
            }
            return 1;
        }
    }

    /* Pass 2: parent / apex match (wildcard cert / multi-SAN CDN / ECH outer name) */
    for (uint32_t i = 0; i < slot->count && i < HW_DNS_MAX_ALIASES; i++) {
        const hw_dns_alias_bind_t *b = &slot->aliases[i];
        if (b->expiry_ns < now_ns) {
            continue;
        }
        if (b->parent_hash == sni_par_h || b->apex_hash == sni_apex_h) {
            if (was_cname) {
                *was_cname = b->is_cname ? 1 : 0;
            }
            return 2;
        }
    }

    return -1; /* Active DNS bindings exist for this IP, but NONE match SNI! */
}

int hw_proto_dns_lookup(const hw_proto_engine_t *eng,
                        const uint8_t ip[16],
                        uint8_t family,
                        const char *sni_or_null,
                        uint64_t now_ns) {
    if (!eng || !ip) {
        return 0;
    }
    int r = hw_dns_lookup_internal(eng, ip, family, sni_or_null, now_ns, NULL);
    return (r > 0) ? 1 : r;
}

/* =========================================================================
 * Section 6: Flow Tap Table Lookup / Allocation (Zero Malloc)
 * ========================================================================= */

static uint32_t hw_flow_get_or_alloc_idx(hw_proto_engine_t *eng,
                                         uint64_t flow_id,
                                         uint8_t dir,
                                         uint64_t now_ns) {
    uint64_t h = (flow_id * 0x9e3779b97f4a7c15ULL) ^ eng->seed_lo ^ ((uint64_t)dir << 56);
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    uint32_t bucket = (uint32_t)(h & (HW_FLOW_BUCKETS - 1U));
    uint32_t base_idx = bucket * HW_FLOW_WAYS;
    hw_flow_meta_t *base = &eng->flow_meta[base_idx];

    uint32_t victim_w = 0;
    uint64_t oldest = UINT64_MAX;
    for (uint32_t w = 0; w < HW_FLOW_WAYS; w++) {
        if (base[w].flow_id == flow_id && base[w].dir == dir && base[w].last_seen_ns != 0) {
            base[w].last_seen_ns = now_ns ? now_ns : 1ULL;
            return base_idx + w;
        }
        if (base[w].last_seen_ns == 0 || base[w].done) {
            if (oldest > 0) {
                victim_w = w;
                oldest = base[w].last_seen_ns == 0 ? 0 : 1;
            }
        } else if (base[w].last_seen_ns < oldest) {
            oldest = base[w].last_seen_ns;
            victim_w = w;
        }
    }

    hw_flow_meta_t *victim = &base[victim_w];
    memset(victim, 0, sizeof(*victim));
    victim->flow_id = flow_id;
    victim->dir = dir;
    victim->last_seen_ns = now_ns ? now_ns : 1ULL;
    return base_idx + victim_w;
}

/* =========================================================================
 * Section 7: TLS ClientHello / ServerHello Parser, JA4/JA4Q/JA4S & Stack Coherence
 * ========================================================================= */

static inline int hw_is_grease(uint16_t v) {
    return ((v & 0x0f0fU) == 0x0a0aU) && (((v >> 8) & 0xffU) == (v & 0xffU));
}

static void hw_sort_u16(uint16_t *arr, size_t n) {
    for (size_t i = 1; i < n; i++) {
        uint16_t key = arr[i];
        size_t j = i;
        while (j > 0 && arr[j - 1] > key) {
            arr[j] = arr[j - 1];
            j--;
        }
        arr[j] = key;
    }
}

static const char *hw_tls_ver_str(uint16_t ver) {
    switch (ver) {
        case 0x0304U: return "13";
        case 0x0303U: return "12";
        case 0x0302U: return "11";
        case 0x0301U: return "10";
        case 0x0300U: return "s3";
        case 0x0002U: return "s2";
        default:      return "00";
    }
}

static int hw_validate_hostname(const uint8_t *buf, size_t len) {
    if (len == 0 || len > HW_PROTO_DNS_MAX_NAME) {
        return 0;
    }
    /* Reject IPv4 literals (all digits and dots) and IPv6 literals (colons) */
    int all_num_dot = 1;
    size_t label_len = 0;
    for (size_t i = 0; i < len; i++) {
        uint8_t c = buf[i];
        if (c == ':') {
            return 0;
        }
        if (c == '.') {
            if (label_len == 0 || label_len > 63U || buf[i - 1] == '-') {
                return 0;
            }
            label_len = 0;
            continue;
        }
        if (!(hw_is_alnum(c) || c == '-' || c == '_')) {
            return 0;
        }
        if (label_len == 0 && c == '-') {
            return 0;
        }
        if (!(c >= '0' && c <= '9')) {
            all_num_dot = 0;
        }
        label_len++;
        if (label_len > 63U) {
            return 0;
        }
    }
    if (label_len == 0 || buf[len - 1] == '-') {
        return 0;
    }
    if (all_num_dot) {
        return 0;
    }
    return 1;
}

static void hw_ja4_hash_u16_list(const uint16_t *a, size_t na,
                                 const uint16_t *b, size_t nb,
                                 char out12[13]) {
    if (na == 0 && nb == 0) {
        memcpy(out12, "000000000000", 13U);
        return;
    }
    static const char hex[] = "0123456789abcdef";
    uint8_t scratch[1024]; /* 128*5 + 1 + 64*5 = 961 bytes max */
    size_t p = 0;

    for (size_t i = 0; i < na && p + 5U < sizeof(scratch); i++) {
        if (i > 0) {
            scratch[p++] = ',';
        }
        scratch[p++] = (uint8_t)hex[(a[i] >> 12) & 0x0FU];
        scratch[p++] = (uint8_t)hex[(a[i] >> 8)  & 0x0FU];
        scratch[p++] = (uint8_t)hex[(a[i] >> 4)  & 0x0FU];
        scratch[p++] = (uint8_t)hex[a[i] & 0x0FU];
    }
    if (nb > 0 && p + 1U < sizeof(scratch)) {
        scratch[p++] = '_';
        for (size_t i = 0; i < nb && p + 5U < sizeof(scratch); i++) {
            if (i > 0) {
                scratch[p++] = ',';
            }
            scratch[p++] = (uint8_t)hex[(b[i] >> 12) & 0x0FU];
            scratch[p++] = (uint8_t)hex[(b[i] >> 8)  & 0x0FU];
            scratch[p++] = (uint8_t)hex[(b[i] >> 4)  & 0x0FU];
            scratch[p++] = (uint8_t)hex[b[i] & 0x0FU];
        }
    }

    uint8_t digest[32];
    hw_sha256(scratch, p, digest);
    hw_bytes_to_hex(digest, 6U, out12);
}

typedef struct hw_tls_parsed {
    uint16_t version;
    uint16_t chosen_cipher;
    uint16_t cipher_count;
    uint16_t ext_count;
    uint8_t  has_sni;
    uint8_t  has_grease;
    uint8_t  has_ech;
    uint8_t  has_supported_groups;
    uint8_t  has_sigalgs;
    uint8_t  has_browser_nss_ext;    /* EMS (0x0017), reneg (0xff01), record_size_limit (0x001c) */
    uint8_t  has_firefox_nss_marker; /* record_size_limit (0x001c) or delegated_credentials (0x0022) */
    uint8_t  has_encrypt_then_mac;   /* encrypt_then_mac (0x0016) — OpenSSL/GnuTLS, never NSS/BoringSSL */
    uint8_t  has_tls13_cipher;       /* 0x1301..0x1305 */
    uint8_t  has_weak_legacy_cipher; /* 3DES (0x000a), RC4 (0x0004/0x0005/0xc007/0xc011), NULL/EXPORT */
    uint8_t  has_key_share;          /* key_share (0x0033) */
    uint8_t  has_psk_modes;          /* psk_key_exchange_modes (0x002d) */
    uint8_t  has_quic_tp;            /* quic_transport_parameters (0x0039) */
    uint8_t  is_server_hello;
    char     alpn_2[3];
    char     alpn_full[32];
    char     sni[256];
    char     ja4[48];
} hw_tls_parsed_t;

static int hw_parse_tls_client_hello(const uint8_t *body, size_t len,
                                     int is_quic,
                                     hw_tls_parsed_t *out) {
    memset(out, 0, sizeof(*out));
    out->alpn_2[0] = '0';
    out->alpn_2[1] = '0';

    size_t pos = 0;
    if (pos + 2U + 32U + 1U > len) {
        return -1;
    }
    uint16_t version = hw_be16(body + pos);
    pos += 2U + 32U; /* client_version + random */

    uint8_t sid_len = body[pos++];
    if (sid_len > 32U || pos + sid_len + 2U > len) {
        return -1;
    }
    pos += sid_len;

    /* Cipher suites */
    uint16_t cs_len = hw_be16(body + pos);
    pos += 2U;
    if (cs_len == 0 || (cs_len & 1U) != 0 || pos + cs_len > len) {
        return -1;
    }
    uint16_t ciphers[128];
    size_t nciphers = 0;
    for (size_t i = 0; i < cs_len; i += 2U) {
        uint16_t cs = hw_be16(body + pos + i);
        if (hw_is_grease(cs)) {
            out->has_grease = 1;
            continue;
        }
        if (cs >= 0x1301U && cs <= 0x1305U) {
            out->has_tls13_cipher = 1;
        }
        if (cs <= 0x000AU || cs == 0xC007U || cs == 0xC011U) {
            out->has_weak_legacy_cipher = 1;
        }
        if (nciphers < 128U) {
            ciphers[nciphers++] = cs;
        }
    }
    pos += cs_len;

    /* Compression methods */
    if (pos + 1U > len) {
        return -1;
    }
    uint8_t comp_len = body[pos++];
    if (comp_len == 0 || pos + comp_len > len) {
        return -1;
    }
    pos += comp_len;

    /* Extensions */
    uint16_t exts[128];
    size_t nexts = 0;
    uint16_t sigalgs[64];
    size_t nsigalgs = 0;

    if (pos < len) {
        if (pos + 2U > len) {
            return -1;
        }
        uint16_t ext_total = hw_be16(body + pos);
        pos += 2U;
        if (pos + ext_total != len) {
            return -1;
        }

        size_t epos = pos;
        size_t eend = pos + ext_total;
        while (epos < eend) {
            if (epos + 4U > eend) {
                return -1;
            }
            uint16_t eid  = hw_be16(body + epos);
            uint16_t elen = hw_be16(body + epos + 2U);
            epos += 4U;
            if (epos + elen > eend) {
                return -1;
            }
            const uint8_t *eval = body + epos;
            epos += elen;

            if (hw_is_grease(eid)) {
                out->has_grease = 1;
                continue;
            }

            /* Reject duplicate non-GREASE extensions */
            for (size_t k = 0; k < nexts; k++) {
                if (exts[k] == eid) {
                    return -1;
                }
            }
            if (nexts < 128U) {
                exts[nexts++] = eid;
            }

            switch (eid) {
                case 0x0000U: { /* server_name (SNI) */
                    if (elen < 2U) return -1;
                    uint16_t list_len = hw_be16(eval);
                    if (2U + list_len != elen || list_len < 3U) return -1;
                    if (eval[2] != 0x00U) return -1; /* host_name type */
                    uint16_t hlen = hw_be16(eval + 3);
                    if (5U + hlen != elen) return -1;
                    /* Normalize optional single trailing dot (FQDN form e.g. "Example.COM.") */
                    size_t norm_len = hlen;
                    if (norm_len > 1U && eval[5U + norm_len - 1U] == '.' &&
                        eval[5U + norm_len - 2U] != '.') {
                        norm_len--;
                    }
                    if (hw_validate_hostname(eval + 5, norm_len)) {
                        out->has_sni = 1;
                        size_t cpy = norm_len < (sizeof(out->sni) - 1U) ? norm_len : (sizeof(out->sni) - 1U);
                        for (size_t j = 0; j < cpy; j++) {
                            out->sni[j] = (char)hw_ascii_lower(eval[5U + j]);
                        }
                        out->sni[cpy] = '\0';
                    }
                    break;
                }
                case 0x000aU: /* supported_groups */
                    out->has_supported_groups = 1;
                    break;
                case 0x000dU: { /* signature_algorithms */
                    out->has_sigalgs = 1;
                    if (elen < 2U) return -1;
                    uint16_t slen = hw_be16(eval);
                    if (2U + slen != elen || (slen & 1U) != 0) return -1;
                    for (size_t j = 0; j < slen; j += 2U) {
                        uint16_t sa = hw_be16(eval + 2U + j);
                        if (hw_is_grease(sa)) {
                            out->has_grease = 1;
                            continue;
                        }
                        if (nsigalgs < 64U) {
                            sigalgs[nsigalgs++] = sa;
                        }
                    }
                    break;
                }
                case 0x0010U: { /* ALPN */
                    if (elen < 2U) return -1;
                    uint16_t alen = hw_be16(eval);
                    if (2U + alen != elen) return -1;
                    size_t ap = 2U;
                    int got_first = 0;
                    while (ap < elen) {
                        uint8_t plen = eval[ap++];
                        if (plen == 0 || ap + plen > elen) return -1;
                        const uint8_t *proto = eval + ap;
                        ap += plen;
                        if (plen == 2U && hw_is_grease(hw_be16(proto))) {
                            out->has_grease = 1;
                            continue;
                        }
                        if (!got_first) {
                            got_first = 1;
                            size_t cpy = plen < (sizeof(out->alpn_full) - 1U)
                                         ? plen : (sizeof(out->alpn_full) - 1U);
                            memcpy(out->alpn_full, proto, cpy);
                            out->alpn_full[cpy] = '\0';
                            uint8_t a = proto[0];
                            uint8_t b = proto[plen - 1U];
                            if (hw_is_alnum(a) && hw_is_alnum(b)) {
                                out->alpn_2[0] = (char)a;
                                out->alpn_2[1] = (char)b;
                            } else {
                                static const char hex[] = "0123456789abcdef";
                                out->alpn_2[0] = hex[(a >> 4) & 0x0FU];
                                out->alpn_2[1] = hex[b & 0x0FU];
                            }
                        }
                    }
                    break;
                }
                case 0x0016U: /* encrypt_then_mac (OpenSSL/GnuTLS marker) */
                    out->has_encrypt_then_mac = 1;
                    break;
                case 0x0017U: /* extended_master_secret */
                case 0xff01U: /* renegotiation_info */
                    out->has_browser_nss_ext = 1;
                    break;
                case 0x001cU: /* record_size_limit (Firefox NSS marker) */
                case 0x0022U: /* delegated_credentials (Firefox NSS marker) */
                    out->has_browser_nss_ext = 1;
                    out->has_firefox_nss_marker = 1;
                    break;
                case 0x002dU: /* psk_key_exchange_modes */
                    out->has_psk_modes = 1;
                    break;
                case 0x0033U: /* key_share */
                    out->has_key_share = 1;
                    break;
                case 0x002bU: { /* supported_versions */
                    if (elen < 3U) return -1;
                    uint8_t vlen = eval[0];
                    if (1U + vlen != elen || (vlen & 1U) != 0 || vlen == 0) return -1;
                    uint16_t max_v = 0;
                    for (size_t j = 0; j < vlen; j += 2U) {
                        uint16_t v = hw_be16(eval + 1U + j);
                        if (hw_is_grease(v)) {
                            out->has_grease = 1;
                            continue;
                        }
                        if (v > max_v) {
                            max_v = v;
                        }
                    }
                    if (max_v > 0) {
                        version = max_v;
                    }
                    break;
                }
                case 0x0039U: /* quic_transport_parameters */
                case 0xffa5U:
                    out->has_quic_tp = 1;
                    break;
                case 0xfe0dU: /* encrypted_client_hello (ECH) */
                    out->has_ech = 1;
                    break;
                default:
                    break;
            }
        }
    }

    out->version = version;
    out->cipher_count = (uint16_t)nciphers;
    out->ext_count = (uint16_t)nexts;

    /* Build FoxIO JA4 / JA4Q string */
    hw_sort_u16(ciphers, nciphers);
    uint16_t exts_for_hash[128];
    size_t nexts_hash = 0;
    for (size_t i = 0; i < nexts; i++) {
        if (exts[i] != 0x0000U && exts[i] != 0x0010U) {
            exts_for_hash[nexts_hash++] = exts[i];
        }
    }
    hw_sort_u16(exts_for_hash, nexts_hash);

    char h_ciphers[13];
    char h_exts[13];
    hw_ja4_hash_u16_list(ciphers, nciphers, NULL, 0U, h_ciphers);
    hw_ja4_hash_u16_list(exts_for_hash, nexts_hash, sigalgs, nsigalgs, h_exts);

    const char *vstr = hw_tls_ver_str(version);
    unsigned cc = nciphers > 99U ? 99U : (unsigned)nciphers;
    unsigned ec = nexts > 99U ? 99U : (unsigned)nexts;

    /* Format: <t|q><ver><d|i><cc:2><ec:2><alpn:2>_<h_ciphers:12>_<h_exts:12> */
    char *j = out->ja4;
    j[0] = is_quic ? 'q' : 't';
    j[1] = vstr[0];
    j[2] = vstr[1];
    j[3] = out->has_sni ? 'd' : 'i';
    j[4] = (char)('0' + (cc / 10U));
    j[5] = (char)('0' + (cc % 10U));
    j[6] = (char)('0' + (ec / 10U));
    j[7] = (char)('0' + (ec % 10U));
    j[8] = out->alpn_2[0];
    j[9] = out->alpn_2[1];
    j[10] = '_';
    memcpy(j + 11, h_ciphers, 12U);
    j[23] = '_';
    memcpy(j + 24, h_exts, 12U);
    j[36] = '\0';
    return 0;
}

static int hw_parse_tls_server_hello(const uint8_t *body, size_t len,
                                     int is_quic,
                                     hw_tls_parsed_t *out) {
    memset(out, 0, sizeof(*out));
    out->is_server_hello = 1;
    out->alpn_2[0] = '0';
    out->alpn_2[1] = '0';

    size_t pos = 0;
    if (pos + 2U + 32U + 1U > len) {
        return -1;
    }
    uint16_t version = hw_be16(body + pos);
    pos += 2U + 32U;

    uint8_t sid_len = body[pos++];
    if (sid_len > 32U || pos + sid_len + 3U > len) {
        return -1;
    }
    pos += sid_len;

    uint16_t chosen_cipher = hw_be16(body + pos);
    pos += 2U;
    pos += 1U; /* compression_method */

    uint16_t exts[64];
    size_t nexts = 0;

    if (pos < len) {
        if (pos + 2U > len) {
            return -1;
        }
        uint16_t ext_total = hw_be16(body + pos);
        pos += 2U;
        if (pos + ext_total != len) {
            return -1;
        }
        size_t epos = pos;
        size_t eend = pos + ext_total;
        while (epos < eend) {
            if (epos + 4U > eend) return -1;
            uint16_t eid  = hw_be16(body + epos);
            uint16_t elen = hw_be16(body + epos + 2U);
            epos += 4U;
            if (epos + elen > eend) return -1;
            const uint8_t *eval = body + epos;
            epos += elen;

            if (nexts < 64U) {
                exts[nexts++] = eid;
            }
            if (eid == 0x002bU && elen == 2U) {
                version = hw_be16(eval);
            } else if (eid == 0x0010U && elen >= 4U) {
                uint16_t alen = hw_be16(eval);
                if (2U + alen == elen && eval[2] > 0 && 3U + eval[2] <= elen) {
                    uint8_t plen = eval[2];
                    const uint8_t *proto = eval + 3;
                    size_t cpy = plen < (sizeof(out->alpn_full) - 1U)
                                 ? plen : (sizeof(out->alpn_full) - 1U);
                    memcpy(out->alpn_full, proto, cpy);
                    out->alpn_full[cpy] = '\0';
                    if (hw_is_alnum(proto[0]) && hw_is_alnum(proto[plen - 1U])) {
                        out->alpn_2[0] = (char)proto[0];
                        out->alpn_2[1] = (char)proto[plen - 1U];
                    }
                }
            }
        }
    }

    out->version = version;
    out->chosen_cipher = chosen_cipher;
    out->cipher_count = 1U;
    out->ext_count = (uint16_t)nexts;

    /* JA4S: <t|q><ver><ec:2><alpn:2>_<cipher:4>_<sha256_12(wire_order_exts)> */
    char h_exts[13];
    hw_ja4_hash_u16_list(exts, nexts, NULL, 0U, h_exts);
    const char *vstr = hw_tls_ver_str(version);
    unsigned ec = nexts > 99U ? 99U : (unsigned)nexts;
    static const char hex[] = "0123456789abcdef";

    char *j = out->ja4;
    j[0] = is_quic ? 'q' : 't';
    j[1] = vstr[0];
    j[2] = vstr[1];
    j[3] = (char)('0' + (ec / 10U));
    j[4] = (char)('0' + (ec % 10U));
    j[5] = out->alpn_2[0];
    j[6] = out->alpn_2[1];
    j[7] = '_';
    j[8]  = hex[(chosen_cipher >> 12) & 0x0FU];
    j[9]  = hex[(chosen_cipher >> 8)  & 0x0FU];
    j[10] = hex[(chosen_cipher >> 4)  & 0x0FU];
    j[11] = hex[chosen_cipher & 0x0FU];
    j[12] = '_';
    memcpy(j + 13, h_exts, 12U);
    j[25] = '\0';
    return 0;
}

/* Check Binary-vs-TLS-Stack Coherence (H5) */
static int hw_check_tls_stack_coherence(const hw_proto_engine_t *eng,
                                        const hw_proto_flow_ctx_t *ctx,
                                        const hw_tls_parsed_t *t,
                                        int is_quic,
                                        uint32_t *flags_out) {
    uint8_t bp = ctx->bin_profile;
    if (bp >= HW_BIN_COUNT) {
        bp = HW_BIN_GENERIC;
    }

    /* 1. Explicit JA4 Pin Check (if operator pinned JA4s for this binary) */
    if (eng->ja4_pin_counts[bp] > 0) {
        int matched = 0;
        for (uint8_t i = 0; i < eng->ja4_pin_counts[bp]; i++) {
            size_t plen = strlen(eng->ja4_pins[bp][i]);
            if (plen > 0 && strncmp(t->ja4, eng->ja4_pins[bp][i], plen) == 0) {
                matched = 1;
                break;
            }
        }
        if (!matched) {
            *flags_out |= HW_PROTO_FLAG_JA4_PIN_MISMATCH;
            return -1;
        }
    }

    /* 2. Universal RFC 8446 TLS 1.3 Structural Coherence Check */
    if (t->version >= 0x0304U) {
        if (!t->has_tls13_cipher) return -1;
        if (!t->has_key_share && !t->has_psk_modes) return -1;
    }

    /* 3. Structural Binary-vs-TLS-Stack Coherence Rules */
    int alpn_is_web = (strcmp(t->alpn_full, "h2") == 0 ||
                       strcmp(t->alpn_full, "h3") == 0 ||
                       strcmp(t->alpn_full, "http/1.1") == 0 ||
                       strncmp(t->alpn_full, "h3-", 3U) == 0);

    switch (bp) {
        case HW_BIN_CHROME:
            /* BoringSSL Chrome: always TLS 1.3 + TLS 1.3 ciphers + key_share + psk_modes + GREASE,
             * modern ciphers (no 3DES/RC4/NULL), never OpenSSL encrypt_then_mac, web ALPN on 443 */
            if (t->version < 0x0304U) return -1;
            if (!t->has_tls13_cipher || !t->has_key_share || !t->has_psk_modes) return -1;
            if (t->has_weak_legacy_cipher || t->has_encrypt_then_mac) return -1;
            if (!is_quic && !t->has_grease) return -1;
            if (t->cipher_count < 6U || t->ext_count < 8U) return -1;
            if (!t->has_supported_groups || !t->has_sigalgs) return -1;
            if (ctx->dst_port == 443U && !alpn_is_web) return -1;
            break;

        case HW_BIN_FIREFOX:
            /* NSS Firefox: always TLS 1.3 + TLS 1.3 ciphers + key_share + psk_modes,
             * never OpenSSL encrypt_then_mac (0x0016), no weak 3DES/RC4, NSS record_size_limit/DC */
            if (t->version < 0x0304U) return -1;
            if (!t->has_tls13_cipher || !t->has_key_share || !t->has_psk_modes) return -1;
            if (t->has_weak_legacy_cipher || t->has_encrypt_then_mac) return -1;
            if (t->cipher_count < 6U || t->ext_count < 8U) return -1;
            if (!t->has_supported_groups || !t->has_sigalgs) return -1;
            if (ctx->dst_port == 443U && !alpn_is_web) return -1;
            if (!is_quic && (!t->has_browser_nss_ext || !t->has_firefox_nss_marker)) return -1;
            if (is_quic && !t->has_quic_tp) return -1;
            break;

        case HW_BIN_CURL:
            /* OpenSSL/GnuTLS curl: TLS 1.2+, >=6 ciphers, >=5 exts, sigalgs */
            if (t->version < 0x0303U) return -1;
            if (t->cipher_count < 6U || t->ext_count < 5U) return -1;
            if (!t->has_sigalgs) return -1;
            break;

        case HW_BIN_APT:
            /* Distro package updater: TLS 1.2+, >=6 ciphers, >=5 exts, must have SNI */
            if (t->version < 0x0303U) return -1;
            if (t->cipher_count < 6U || t->ext_count < 5U) return -1;
            if (!t->has_sni) return -1;
            break;

        case HW_BIN_PYTHON:
            if (t->version < 0x0303U) return -1;
            if (t->cipher_count < 5U || t->ext_count < 4U) return -1;
            break;

        case HW_BIN_RESOLVER:
            if (t->version < 0x0303U || t->cipher_count < 4U) return -1;
            break;

        case HW_BIN_SSH:
            /* OpenSSH binary should never emit TLS ClientHello */
            return -1;

        case HW_BIN_UNTRUSTED:
            if (t->version < 0x0303U || t->cipher_count < 4U || t->ext_count < 3U) return -1;
            break;

        default:
            /* Generic: flag obsolete SSLv3/TLS1.0/1.1 or ultra-minimal custom C2 (<=2 ciphers) */
            if (t->version < 0x0303U || t->cipher_count <= 2U) return -1;
            break;
    }

    return 0;
}

/* Shared Coherence Evaluation for Parsed TLS/QUIC ClientHello */
static hw_proto_verdict_t hw_eval_client_hello(hw_proto_engine_t *eng,
                                               const hw_proto_flow_ctx_t *ctx,
                                               const hw_tls_parsed_t *t,
                                               int is_quic,
                                               uint32_t quic_ver,
                                               uint32_t quic_pn,
                                               uint8_t quic_pn_len,
                                               uint32_t extra_flags) {
    hw_proto_verdict_t v;
    memset(&v, 0, sizeof(v));
    v.action = HW_PROTO_ACT_PASS;
    v.reason = HW_PROTO_REASON_OK;
    v.proto_detected = is_quic
                       ? ((quic_ver == HW_QUIC_VERSION_2) ? HW_PROTO_KIND_QUIC_V2 : HW_PROTO_KIND_QUIC_V1)
                       : HW_PROTO_KIND_TLS;
    v.flags = extra_flags;
    if (t->has_grease) v.flags |= HW_PROTO_FLAG_GREASE_PRESENT;
    if (t->has_ech)    v.flags |= HW_PROTO_FLAG_ECH_PRESENT;
    v.tls_version  = t->version;
    v.cipher_count = t->cipher_count;
    v.ext_count    = t->ext_count;
    v.quic_version = quic_ver;
    v.quic_pn      = quic_pn;
    v.quic_pn_len  = quic_pn_len;
    memcpy(v.ja4, t->ja4, sizeof(v.ja4));
    memcpy(v.sni, t->sni, sizeof(v.sni));
    memcpy(v.alpn, t->alpn_full, sizeof(v.alpn));

    /* 1. Port 853 DoT / DoQ Gate */
    if ((eng->cfg_flags & HW_PROTO_CFG_ENFORCE_DOH_DOT_DOQ) && ctx->dst_port == 853U) {
        if (ctx->bin_profile != HW_BIN_RESOLVER ||
            !hw_is_configured_resolver(eng, ctx->dst_ip, ctx->family)) {
            eng->stats.doh_dot_doq_blocked++;
            v.action = HW_PROTO_ACT_BLOCK;
            v.reason = HW_PROTO_REASON_DOT_DOQ_BYPASS;
            return v;
        }
    }

    /* 2. QUIC DoQ ALPN Bypass Check (even on non-853 ports like 443/8853!) */
    if (is_quic && (strncmp(t->alpn_full, "doq", 3U) == 0)) {
        v.flags |= HW_PROTO_FLAG_DOQ_ALPN;
        if ((eng->cfg_flags & HW_PROTO_CFG_ENFORCE_DOH_DOT_DOQ) &&
            (ctx->bin_profile != HW_BIN_RESOLVER ||
             !hw_is_configured_resolver(eng, ctx->dst_ip, ctx->family))) {
            eng->stats.doh_dot_doq_blocked++;
            v.action = HW_PROTO_ACT_BLOCK;
            v.reason = HW_PROTO_REASON_DOQ_BYPASS;
            return v;
        }
    }

    /* 3. Known DoH Resolver SNI / IP Bypass Check */
    if (eng->cfg_flags & HW_PROTO_CFG_ENFORCE_DOH_DOT_DOQ) {
        int is_doh_sni = hw_is_known_doh_sni(eng, t->sni);
        int is_doh_ip  = hw_is_known_doh_ip(ctx->dst_ip, ctx->family);
        if (is_doh_sni || is_doh_ip) {
            v.flags |= HW_PROTO_FLAG_DOH_ENDPOINT;
            if (!hw_doh_allowed_for_profile(eng, ctx->bin_profile, ctx->dst_ip, ctx->family)) {
                eng->stats.doh_dot_doq_blocked++;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_DOH_BYPASS;
                return v;
            }
        }
    }

    /* 4. Unauthorized ECH concealment from non-browser untrusted/updater profiles */
    if (t->has_ech) {
        int is_browser = (ctx->bin_profile == HW_BIN_FIREFOX || ctx->bin_profile == HW_BIN_CHROME);
        if (!is_browser &&
            (ctx->bin_profile == HW_BIN_UNTRUSTED ||
             ctx->bin_profile == HW_BIN_APT ||
             (eng->cfg_flags & HW_PROTO_CFG_STRICT_NONBROWSER_ECH))) {
            v.action = HW_PROTO_ACT_BLOCK;
            v.reason = HW_PROTO_REASON_UNAUTH_ECH;
            return v;
        }
    }

    /* 5. Binary-vs-TLS-Stack Coherence (H5) */
    if (eng->cfg_flags & HW_PROTO_CFG_ENFORCE_STACK_COH) {
        if (hw_check_tls_stack_coherence(eng, ctx, t, is_quic, &v.flags) != 0) {
            eng->stats.tls_stack_dissonance++;
            v.action = HW_PROTO_ACT_BLOCK;
            v.reason = HW_PROTO_REASON_TLS_STACK_DISSONANCE;
            return v;
        }
    }

    /* 6. CNAME-Aware Wire DNS RRset/TTL Coherence & Bare-IP Check (H5/H6) */
    if (eng->cfg_flags & HW_PROTO_CFG_ENFORCE_DNS_BINDING) {
        int ip_exempt  = hw_ip_is_exempt_direct(ctx->dst_ip, ctx->family);
        int bin_exempt = hw_bin_is_exempt_direct_ip(ctx->bin_profile) ||
                         (ctx->bin_profile == HW_BIN_RESOLVER &&
                          hw_is_configured_resolver(eng, ctx->dst_ip, ctx->family));
        if (ip_exempt)  v.flags |= HW_PROTO_FLAG_DNS_EXEMPT_IP;
        if (bin_exempt) v.flags |= HW_PROTO_FLAG_DNS_EXEMPT_BIN;

        int was_cname = 0;
        int dns_rc = hw_dns_lookup_internal(eng, ctx->dst_ip, ctx->family,
                                            t->has_sni ? t->sni : NULL,
                                            ctx->now_ns, &was_cname);
        if (dns_rc > 0) {
            v.flags |= HW_PROTO_FLAG_DNS_MATCHED;
            if (was_cname) {
                v.flags |= HW_PROTO_FLAG_DNS_CNAME_MATCH;
            }
            /* Active DNS exists for dst_ip, but client sent bare-IP TLS without SNI! */
            if (!t->has_sni && !ip_exempt && !bin_exempt) {
                eng->stats.dns_bare_ip_flagged++;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_DNS_BYPASS_BARE_IP;
                return v;
            }
        } else if (dns_rc < 0) {
            /* Active DNS RRset exists for dst_ip, and SNI does NOT match! */
            if (!ip_exempt && !bin_exempt) {
                eng->stats.sni_dns_mismatches++;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_SNI_DNS_MISMATCH;
                return v;
            }
        } else {
            /* No active (or expired) DNS binding for dst_ip */
            if (!ip_exempt && !bin_exempt) {
                eng->stats.dns_bare_ip_flagged++;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_DNS_BYPASS_BARE_IP;
                return v;
            }
        }
    }

    return v;
}

/* =========================================================================
 * Section 8: Wire-Level RFC 1035 DNS Parser & 5-Feature Tunneling Detector
 * ========================================================================= */

/* Strict anti-loop, anti-OOB, strictly-backward DNS wire name reader.
 * `rdata_end` caps literal/pointer bytes read BEFORE the first compression jump
 * (pass `len` for QNAME/RR owner names, or `rdata_pos + rdlen` for RDATA names). */
static int hw_dns_read_name_bounded(const uint8_t *pkt, size_t len, size_t rdata_end,
                                    size_t *pos, char *out, size_t out_cap, size_t *out_len) {
    size_t cur = *pos;
    size_t jumped_end = 0;
    int jumped = 0;
    unsigned jumps = 0;
    size_t min_offset = len; /* Strictly backward bound: every pointer must be < min_offset */
    size_t olen = 0;

    if (rdata_end > len) {
        rdata_end = len;
    }

    while (1) {
        size_t lim = jumped ? len : rdata_end;
        if (cur >= lim) {
            return -1;
        }
        uint8_t b = pkt[cur];
        if (b == 0x00U) {
            cur += 1U;
            break;
        }
        uint8_t type = b & 0xC0U;
        if (type == 0xC0U) {
            if (cur + 1U >= lim) {
                return -1;
            }
            if (++jumps > HW_PROTO_DNS_MAX_JUMPS) {
                return -1;
            }
            size_t ptr = (((size_t)(b & 0x3FU)) << 8) | (size_t)pkt[cur + 1U];
            /* Strict anti-loop + header-guard + backward-only invariant */
            if (ptr < 12U || ptr >= len || ptr >= cur || ptr >= min_offset) {
                return -1;
            }
            if (!jumped) {
                jumped_end = cur + 2U;
                jumped = 1;
            }
            min_offset = ptr;
            cur = ptr;
            continue;
        }
        if (type != 0x00U) {
            /* Reserved 0x40 / 0x80 label bits are malformed */
            return -1;
        }
        size_t llen = (size_t)b;
        if (llen > 63U || cur + 1U + llen > lim) {
            return -1;
        }
        if (olen > 0) {
            if (olen + 1U >= out_cap || olen + 1U > HW_PROTO_DNS_MAX_NAME) {
                return -1;
            }
            out[olen++] = '.';
        }
        if (olen + llen >= out_cap || olen + llen > HW_PROTO_DNS_MAX_NAME) {
            return -1;
        }
        for (size_t i = 0; i < llen; i++) {
            out[olen++] = (char)hw_ascii_lower(pkt[cur + 1U + i]);
        }
        cur += 1U + llen;
    }

    out[olen] = '\0';
    *out_len = olen;
    *pos = jumped ? jumped_end : cur;
    return 0;
}

static int hw_dns_read_name(const uint8_t *pkt, size_t len, size_t *pos,
                            char *out, size_t out_cap, size_t *out_len) {
    return hw_dns_read_name_bounded(pkt, len, len, pos, out, out_cap, out_len);
}

static float hw_shannon_entropy(const char *s, size_t len) {
    if (len == 0) {
        return 0.0f;
    }
    uint32_t freq[256];
    memset(freq, 0, sizeof(freq));
    size_t valid = 0;
    for (size_t i = 0; i < len; i++) {
        uint8_t c = (uint8_t)s[i];
        if (c == '.') continue;
        freq[c]++;
        valid++;
    }
    if (valid == 0) {
        return 0.0f;
    }
    double h = 0.0;
    double inv = 1.0 / (double)valid;
    for (int i = 0; i < 256; i++) {
        if (freq[i] > 0) {
            double p = (double)freq[i] * inv;
            h -= p * hw_log2_f64(p);
        }
    }
    return (float)h;
}

/* Helper: check whether any label in [s, s+len) looks like a long high-entropy/encoded tunnel chunk */
static int hw_dns_prefix_has_tunnel_label(const char *s, size_t len) {
    size_t i = 0;
    size_t lbl_cnt = 0;
    while (i < len) {
        size_t start = i;
        while (i < len && s[i] != '.') i++;
        size_t l = i - start;
        lbl_cnt++;
        if (l >= 20U) {
            float e = hw_shannon_entropy(s + start, l);
            if (e >= 3.30f || l >= 28U) {
                return 1;
            }
        }
        if (i < len && s[i] == '.') i++;
    }
    if (lbl_cnt >= 3U && len >= 32U) {
        return 1;
    }
    return 0;
}

/* Structural benign DNS exemptions (0% FPR AND immune to spoofed-prefix tunnel hijacking!) */
static int hw_dns_is_benign_exempt(const char *qname, size_t qlen, uint16_t qtype) {
    if (qlen == 0) {
        return 1;
    }
    /* QTYPE=NULL (10) is NEVER legitimate for DMARC/DKIM/SPF/SRV/mDNS */
    if (qtype == 10U) {
        return 0;
    }

    if (hw_domain_ends_with(qname, qlen, "svc.cluster.local")) return 1;
    if (hw_domain_ends_with(qname, qlen, "cluster.local"))     return 1;
    if (hw_domain_ends_with(qname, qlen, "local"))             return 1;
    if (hw_domain_ends_with(qname, qlen, "in-addr.arpa"))      return 1;
    if (hw_domain_ends_with(qname, qlen, "ip6.arpa"))          return 1;
    if (hw_domain_ends_with(qname, qlen, "ts.net"))            return 1;

    const char *p_str = NULL, *apex_str = NULL;
    size_t p_len = 0, apex_len = 0;
    hw_extract_domain_parts(qname, qlen, &p_str, &p_len, &apex_str, &apex_len);

    /* _dmarc.<domain>: only exempt TXT with clean short domain above apex (reject _dmarc.<b32>.<apex>) */
    if (qlen > 7U && hw_strcasecmp_n(qname, "_dmarc.", 7U) == 0) {
        if (qtype != 16U && qtype != 0U) return 0;
        const char *rest = qname + 7U;
        size_t rlen = qlen - 7U;
        if (rest >= apex_str) return 1; /* _dmarc.<apex> */
        size_t extra = (size_t)(apex_str - rest - 1);
        if (extra <= 20U && !hw_dns_prefix_has_tunnel_label(rest, extra) && rlen < 64U) {
            return 1;
        }
        return 0;
    }

    /* _spf.<domain> / *._spf.<domain>: only exempt TXT with clean short labels */
    if (qlen > 5U && hw_strcasecmp_n(qname, "_spf.", 5U) == 0) {
        if (qtype != 16U && qtype != 0U) return 0;
        const char *rest = qname + 5U;
        if (rest >= apex_str) return 1;
        size_t extra = (size_t)(apex_str - rest - 1);
        return (extra <= 20U && !hw_dns_prefix_has_tunnel_label(rest, extra));
    }
    const char *spf_pos = strstr(qname, "._spf.");
    if (spf_pos != NULL) {
        if (qtype != 16U && qtype != 0U) return 0;
        size_t pre = (size_t)(spf_pos - qname);
        return (pre <= 20U && !hw_dns_prefix_has_tunnel_label(qname, pre));
    }

    /* _acme-challenge.<domain>: only exempt TXT without long encoded subdomain chains */
    if (qlen > 16U && hw_strcasecmp_n(qname, "_acme-challenge.", 16U) == 0) {
        if (qtype != 16U && qtype != 0U) return 0;
        const char *rest = qname + 16U;
        if (rest >= apex_str) return 1;
        size_t extra = (size_t)(apex_str - rest - 1);
        return (extra <= 24U && !hw_dns_prefix_has_tunnel_label(rest, extra));
    }

    /* <selector>._domainkey.<domain>: only exempt TXT/CNAME with single short non-tunnel selector */
    const char *dk_pos = strstr(qname, "._domainkey.");
    if (dk_pos != NULL) {
        if (qtype != 16U && qtype != 5U && qtype != 0U) return 0;
        size_t sel_len = (size_t)(dk_pos - qname);
        if (sel_len == 0 || sel_len > 24U || memchr(qname, '.', sel_len) != NULL) {
            return 0;
        }
        if (sel_len >= 16U && hw_shannon_entropy(qname, sel_len) >= 3.40f) {
            return 0;
        }
        const char *after = dk_pos + 12U;
        if (after < apex_str) {
            size_t extra = (size_t)(apex_str - after - 1);
            if (extra > 24U || hw_dns_prefix_has_tunnel_label(after, extra)) {
                return 0;
            }
        }
        return 1;
    }

    /* SRV records (_service._tcp.* / _service._udp.* / _service._tls.*) */
    if (qname[0] == '_') {
        const char *proto_pos = strstr(qname, "._tcp.");
        if (!proto_pos) proto_pos = strstr(qname, "._udp.");
        if (!proto_pos) proto_pos = strstr(qname, "._tls.");
        if (proto_pos != NULL) {
            size_t svc_len = (size_t)(proto_pos - qname);
            if (svc_len > 24U || memchr(qname, '.', svc_len) != NULL) return 0;
            const char *after = proto_pos + 6U;
            if (after < apex_str) {
                size_t extra = (size_t)(apex_str - after - 1);
                if (hw_dns_prefix_has_tunnel_label(after, extra)) return 0;
            }
            return 1;
        }
    }
    return 0;
}

/* Evaluate subdomain encoding ratio (hex / base32 / pure-numeric / short-label-split hex) */
static int hw_dns_label_looks_encoded(const char *sub, size_t sub_len,
                                      uint16_t *max_label_out,
                                      uint16_t *label_count_out) {
    size_t max_l = 0;
    size_t lbl_count = 0;
    int encoded_hits = 0;
    int short_hex_or_num_lbls = 0;
    size_t total_hex_chars = 0;
    size_t total_chars = 0;
    size_t i = 0;

    while (i < sub_len) {
        size_t start = i;
        while (i < sub_len && sub[i] != '.') {
            i++;
        }
        size_t l = i - start;
        if (l > 0) {
            lbl_count++;
            total_chars += l;
            if (l > max_l) {
                max_l = l;
            }
            size_t hex_cnt = 0, b32_cnt = 0, digit_cnt = 0, alpha_cnt = 0, vowel_cnt = 0;
            for (size_t k = start; k < start + l; k++) {
                uint8_t c = (uint8_t)sub[k];
                if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) hex_cnt++;
                if ((c >= 'a' && c <= 'z') || (c >= '2' && c <= '7')) b32_cnt++;
                if (c >= '0' && c <= '9') digit_cnt++;
                if (c >= 'a' && c <= 'z') {
                    alpha_cnt++;
                    if (c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u') vowel_cnt++;
                }
            }
            total_hex_chars += hex_cnt;
            if (l >= 14U && digit_cnt == l) {
                /* Pure numeric long encoding (e.g., 22-digit exfil chunks) */
                encoded_hits++;
            } else if (l >= 16U) {
                if (hex_cnt == l && digit_cnt >= 3U && alpha_cnt >= 3U) {
                    encoded_hits++;
                } else if (b32_cnt == l && digit_cnt >= 3U && l >= 20U) {
                    encoded_hits++;
                } else if (l >= 28U && digit_cnt >= 4U && alpha_cnt >= 6U) {
                    encoded_hits++;
                } else if (l >= 20U && alpha_cnt == l && vowel_cnt * 6U < alpha_cnt) {
                    /* Low-vowel / custom consonant alphabet encoding */
                    encoded_hits++;
                }
            } else if (l >= 6U && hex_cnt == l && (digit_cnt >= 1U || l >= 8U)) {
                short_hex_or_num_lbls++;
            }
        }
        if (i < sub_len && sub[i] == '.') {
            i++;
        }
    }

    /* Multi-label short-chunk tunnel (e.g., a1b2c3d4.e5f60718.9a0b1c2d.3e4f5a6b.apex) */
    if (short_hex_or_num_lbls >= 3 && total_chars >= 24U) {
        encoded_hits++;
    } else if (lbl_count >= 4U && total_chars >= 28U && total_hex_chars * 10U >= total_chars * 8U) {
        encoded_hits++;
    }

    if (max_label_out) {
        *max_label_out = (uint16_t)max_l;
    }
    if (label_count_out) {
        *label_count_out = (uint16_t)lbl_count;
    }
    return encoded_hits > 0;
}

static hw_dns_proc_dga_t *hw_dns_proc_dga_get(hw_proto_engine_t *eng,
                                              uint64_t proc_id,
                                              uint64_t now_ns) {
    uint8_t keybuf[8];
    hw_put_be64(keybuf, proc_id);
    uint64_t kh = hw_siphash24_internal(eng->seed_lo, eng->seed_hi, keybuf, sizeof(keybuf));
    uint32_t bucket = (uint32_t)(kh & (HW_DNS_PROC_BUCKETS - 1U));
    hw_dns_proc_dga_t *base = &eng->dns_proc_dga[bucket * HW_DNS_PROC_WAYS];

    hw_dns_proc_dga_t *victim = &base[0];
    uint64_t oldest = UINT64_MAX;
    for (uint32_t w = 0; w < HW_DNS_PROC_WAYS; w++) {
        if (base[w].proc_id == proc_id && base[w].last_seen_ns != 0) {
            if (now_ns > base[w].win_start_ns &&
                (now_ns - base[w].win_start_ns) > 60000000000ULL) {
                memset(&base[w], 0, sizeof(base[w]));
                base[w].proc_id = proc_id;
                base[w].win_start_ns = now_ns;
            }
            base[w].last_seen_ns = now_ns ? now_ns : 1ULL;
            return &base[w];
        }
        if (base[w].last_seen_ns == 0) {
            victim = &base[w];
            oldest = 0;
        } else if (base[w].last_seen_ns < oldest) {
            oldest = base[w].last_seen_ns;
            victim = &base[w];
        }
    }
    memset(victim, 0, sizeof(*victim));
    victim->proc_id = proc_id;
    victim->win_start_ns = now_ns;
    victim->last_seen_ns = now_ns ? now_ns : 1ULL;
    return victim;
}

static uint32_t hw_dns_estimate_unique(const uint64_t bm[8]) {
    uint32_t bits = 0;
    for (int i = 0; i < 8; i++) {
        uint64_t x = bm[i];
        while (x) {
            x &= (x - 1ULL);
            bits++;
        }
    }
    if (bits == 0) return 0;
    if (bits >= 511U) return 3200U;
    double est = -512.0 * hw_ln_f64(1.0 - ((double)bits / 512.0));
    return (uint32_t)(est + 0.5);
}

static hw_dns_tun_entry_t *hw_dns_tun_get(hw_proto_engine_t *eng,
                                          uint64_t apex_hash,
                                          uint64_t proc_id,
                                          uint64_t now_ns) {
    uint8_t keybuf[16];
    hw_put_be64(keybuf, apex_hash);
    hw_put_be64(keybuf + 8, proc_id);
    uint64_t kh = hw_siphash24_internal(eng->seed_lo, eng->seed_hi, keybuf, sizeof(keybuf));
    uint32_t bucket = (uint32_t)(kh & (HW_DNS_TUN_BUCKETS - 1U));
    hw_dns_tun_entry_t *base = &eng->dns_tuns[bucket * HW_DNS_TUN_WAYS];

    hw_dns_tun_entry_t *victim = &base[0];
    uint64_t oldest = UINT64_MAX;
    for (uint32_t w = 0; w < HW_DNS_TUN_WAYS; w++) {
        if (base[w].key_hash == kh && base[w].apex_hash == apex_hash && base[w].query_count > 0) {
            /* Reset 60-second sliding window if expired (wrap-safe near UINT64_MAX) */
            if (now_ns > base[w].win_start_ns &&
                (now_ns - base[w].win_start_ns) > 60000000000ULL) {
                memset(&base[w], 0, sizeof(base[w]));
                base[w].key_hash = kh;
                base[w].apex_hash = apex_hash;
                base[w].win_start_ns = now_ns;
            }
            base[w].last_seen_ns = now_ns;
            return &base[w];
        }
        if (base[w].query_count == 0) {
            victim = &base[w];
            oldest = 0;
        } else if (base[w].last_seen_ns < oldest) {
            oldest = base[w].last_seen_ns;
            victim = &base[w];
        }
    }

    memset(victim, 0, sizeof(*victim));
    victim->key_hash = kh;
    victim->apex_hash = apex_hash;
    victim->win_start_ns = now_ns;
    victim->last_seen_ns = now_ns;
    return victim;
}

typedef struct hw_dns_local_cname {
    char     owner[256];
    size_t   owner_len;
    char     target[256];
    size_t   target_len;
    uint64_t expiry_ns;
} hw_dns_local_cname_t;

typedef struct hw_dns_local_addr {
    char     owner[256];
    size_t   owner_len;
    uint8_t  ip[16];
    uint8_t  family;
    uint8_t  qtype;
    uint64_t expiry_ns;
} hw_dns_local_addr_t;

/* Parse SVCB (64) / HTTPS (65) SvcParams for ipv4hint(4) and ipv6hint(6) */
static void hw_dns_parse_svcb_hints(const uint8_t *pkt, size_t len,
                                    size_t rdata_pos, size_t rdlen,
                                    const char *owner, size_t owner_len,
                                    uint64_t expiry_ns,
                                    hw_dns_local_addr_t *addrs, size_t *naddrs, size_t max_addrs,
                                    uint8_t qtype) {
    size_t p = rdata_pos;
    size_t end = rdata_pos + rdlen;
    if (end > len || p + 2U > end) {
        return;
    }
    uint16_t priority = hw_be16(pkt + p);
    p += 2U;

    /* TargetName (uncompressed wire name per RFC 9460 §2.2, use safe reader) */
    char tname[256];
    size_t tlen = 0;
    if (hw_dns_read_name(pkt, end, &p, tname, sizeof(tname), &tlen) != 0) {
        return;
    }
    if (priority == 0) {
        return; /* AliasMode has no SvcParams */
    }
    while (p + 4U <= end) {
        uint16_t skey = hw_be16(pkt + p);
        uint16_t slen = hw_be16(pkt + p + 2U);
        p += 4U;
        if (p + slen > end) {
            break;
        }
        if (skey == 4U && (slen % 4U) == 0) { /* ipv4hint */
            for (size_t off = 0; off < slen && *naddrs < max_addrs; off += 4U) {
                hw_dns_local_addr_t *a = &addrs[(*naddrs)++];
                memcpy(a->owner, owner, owner_len + 1U);
                a->owner_len = owner_len;
                memset(a->ip, 0, 16U);
                memcpy(a->ip, pkt + p + off, 4U);
                a->family = HW_AF_INET;
                a->qtype = qtype;
                a->expiry_ns = expiry_ns;
            }
        } else if (skey == 6U && (slen % 16U) == 0) { /* ipv6hint */
            for (size_t off = 0; off < slen && *naddrs < max_addrs; off += 16U) {
                hw_dns_local_addr_t *a = &addrs[(*naddrs)++];
                memcpy(a->owner, owner, owner_len + 1U);
                a->owner_len = owner_len;
                memcpy(a->ip, pkt + p + off, 16U);
                a->family = HW_AF_INET6;
                a->qtype = qtype;
                a->expiry_ns = expiry_ns;
            }
        }
        p += slen;
    }
}

hw_proto_verdict_t hw_proto_inspect_dns(hw_proto_engine_t *eng,
                                        const hw_proto_flow_ctx_t *ctx,
                                        const uint8_t *dns_msg,
                                        uint32_t len) {
    hw_proto_verdict_t v;
    memset(&v, 0, sizeof(v));
    v.proto_detected = HW_PROTO_KIND_DNS;
    v.action = HW_PROTO_ACT_PASS;
    v.reason = HW_PROTO_REASON_OK;

    if (!eng || !ctx || !dns_msg) {
        v.action = HW_PROTO_ACT_BLOCK;
        v.reason = HW_PROTO_REASON_DNS_MALFORMED;
        return v;
    }
    eng->stats.dns_msgs_total++;

    if (len < 12U) {
        eng->stats.dns_malformed++;
        v.action = HW_PROTO_ACT_BLOCK;
        v.reason = HW_PROTO_REASON_DNS_MALFORMED;
        return v;
    }

    uint16_t flags   = hw_be16(dns_msg + 2);
    uint16_t qdcount = hw_be16(dns_msg + 4);
    uint16_t ancount = hw_be16(dns_msg + 6);
    uint16_t nscount = hw_be16(dns_msg + 8);
    uint16_t arcount = hw_be16(dns_msg + 10);

    int is_resp = (flags & 0x8000U) != 0;
    uint8_t rcode = (uint8_t)(flags & 0x000FU);
    v.dns_rcode = rcode;

    if (qdcount > 16U || (uint32_t)ancount + nscount + arcount > 128U) {
        eng->stats.dns_malformed++;
        v.action = HW_PROTO_ACT_BLOCK;
        v.reason = HW_PROTO_REASON_DNS_MALFORMED;
        return v;
    }

    size_t pos = 12U;
    char qname[256] = {0};
    size_t qname_len = 0;
    uint16_t qtype = 0;

    for (uint16_t i = 0; i < qdcount; i++) {
        char tmp_name[256];
        size_t tmp_len = 0;
        if (hw_dns_read_name(dns_msg, len, &pos, tmp_name, sizeof(tmp_name), &tmp_len) != 0) {
            eng->stats.dns_malformed++;
            v.action = HW_PROTO_ACT_BLOCK;
            v.reason = HW_PROTO_REASON_DNS_MALFORMED;
            return v;
        }
        if (pos + 4U > len) {
            eng->stats.dns_malformed++;
            v.action = HW_PROTO_ACT_BLOCK;
            v.reason = HW_PROTO_REASON_DNS_MALFORMED;
            return v;
        }
        uint16_t qt = hw_be16(dns_msg + pos);
        pos += 4U; /* QTYPE + QCLASS */
        if (i == 0) {
            memcpy(qname, tmp_name, tmp_len + 1U);
            qname_len = tmp_len;
            qtype = qt;
        }
    }

    memcpy(v.sni, qname, qname_len + 1U);
    v.dns_qtype = qtype;

    /* Parse RRs (Answers, Authority, Additional) */
    hw_dns_local_cname_t local_cnames[16];
    size_t ncnames = 0;
    hw_dns_local_cname_t local_srvs[8];
    size_t nsrvs = 0;
    hw_dns_local_addr_t local_addrs[32];
    size_t naddrs = 0;

    uint32_t txt_null_bytes = 0;
    uint32_t total_rr = (uint32_t)ancount + nscount + arcount;
    uint8_t parsed_answers = 0;

    for (uint32_t i = 0; i < total_rr; i++) {
        char rname[256];
        size_t rlen = 0;
        if (hw_dns_read_name(dns_msg, len, &pos, rname, sizeof(rname), &rlen) != 0) {
            eng->stats.dns_malformed++;
            v.action = HW_PROTO_ACT_BLOCK;
            v.reason = HW_PROTO_REASON_DNS_MALFORMED;
            return v;
        }
        if (pos + 10U > len) {
            eng->stats.dns_malformed++;
            v.action = HW_PROTO_ACT_BLOCK;
            v.reason = HW_PROTO_REASON_DNS_MALFORMED;
            return v;
        }
        uint16_t rtype  = hw_be16(dns_msg + pos);
        uint32_t ttl    = hw_be32(dns_msg + pos + 4U);
        uint16_t rdlen  = hw_be16(dns_msg + pos + 8U);
        pos += 10U;
        if (pos + rdlen > len) {
            eng->stats.dns_malformed++;
            v.action = HW_PROTO_ACT_BLOCK;
            v.reason = HW_PROTO_REASON_DNS_MALFORMED;
            return v;
        }

        size_t rdata_pos = pos;
        size_t rdata_end = pos + rdlen;
        pos = rdata_end;

        /* Skip EDNS0 OPT pseudo-RR (type 41) for answer binding */
        if (rtype == 41U) {
            continue;
        }

        int in_answer_or_add = (i < ancount) || (i >= (uint32_t)ancount + nscount);
        if (i < ancount) {
            parsed_answers++;
        }

        uint32_t ttl_clamped = (ttl == 0U) ? 1U : ((ttl > 86400U) ? 86400U : ttl);
        uint64_t ttl_ns = (uint64_t)ttl_clamped * 1000000000ULL;
        uint64_t expiry_ns = (ctx->now_ns > UINT64_MAX - ttl_ns) ? UINT64_MAX : (ctx->now_ns + ttl_ns);

        if (rtype == 1U) { /* A */
            if (rdlen != 4U) {
                eng->stats.dns_malformed++;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_DNS_MALFORMED;
                return v;
            }
            if (is_resp && in_answer_or_add && naddrs < 32U) {
                hw_dns_local_addr_t *a = &local_addrs[naddrs++];
                memcpy(a->owner, rname, rlen + 1U);
                a->owner_len = rlen;
                memset(a->ip, 0, 16U);
                memcpy(a->ip, dns_msg + rdata_pos, 4U);
                a->family = HW_AF_INET;
                a->qtype = 1U;
                a->expiry_ns = expiry_ns;
            }
        } else if (rtype == 28U) { /* AAAA */
            if (rdlen != 16U) {
                eng->stats.dns_malformed++;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_DNS_MALFORMED;
                return v;
            }
            if (is_resp && in_answer_or_add && naddrs < 32U) {
                hw_dns_local_addr_t *a = &local_addrs[naddrs++];
                memcpy(a->owner, rname, rlen + 1U);
                a->owner_len = rlen;
                memcpy(a->ip, dns_msg + rdata_pos, 16U);
                a->family = HW_AF_INET6;
                a->qtype = 28U;
                a->expiry_ns = expiry_ns;
            }
        } else if (rtype == 5U) { /* CNAME */
            char cname_tgt[256];
            size_t ct_len = 0;
            size_t cp = rdata_pos;
            if (hw_dns_read_name_bounded(dns_msg, len, rdata_end, &cp,
                                         cname_tgt, sizeof(cname_tgt), &ct_len) != 0 ||
                cp != rdata_end) {
                eng->stats.dns_malformed++;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_DNS_MALFORMED;
                return v;
            }
            if (is_resp) {
                if (ncnames < 16U) {
                    hw_dns_local_cname_t *c = &local_cnames[ncnames++];
                    memcpy(c->owner, rname, rlen + 1U);
                    c->owner_len = rlen;
                    memcpy(c->target, cname_tgt, ct_len + 1U);
                    c->target_len = ct_len;
                    c->expiry_ns = expiry_ns;
                }
                hw_dns_cname_insert(eng, rname, rlen, cname_tgt, ct_len, expiry_ns);
                txt_null_bytes += (uint32_t)ct_len;
            }
        } else if (rtype == 2U || rtype == 12U) { /* NS / PTR: strict bounded RDATA name validation */
            char dname[256];
            size_t dlen = 0;
            size_t dp = rdata_pos;
            if (hw_dns_read_name_bounded(dns_msg, len, rdata_end, &dp,
                                         dname, sizeof(dname), &dlen) != 0 ||
                dp != rdata_end) {
                eng->stats.dns_malformed++;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_DNS_MALFORMED;
                return v;
            }
        } else if (rtype == 33U) { /* SRV: priority(2) + weight(2) + port(2) + target */
            if (rdlen < 7U) {
                eng->stats.dns_malformed++;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_DNS_MALFORMED;
                return v;
            }
            char srv_tgt[256];
            size_t st_len = 0;
            size_t sp = rdata_pos + 6U;
            if (hw_dns_read_name_bounded(dns_msg, len, rdata_end, &sp,
                                         srv_tgt, sizeof(srv_tgt), &st_len) != 0 ||
                sp != rdata_end) {
                eng->stats.dns_malformed++;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_DNS_MALFORMED;
                return v;
            }
            if (is_resp && i < ancount && nsrvs < 8U) {
                hw_dns_local_cname_t *s = &local_srvs[nsrvs++];
                memcpy(s->owner, rname, rlen + 1U);
                s->owner_len = rlen;
                memcpy(s->target, srv_tgt, st_len + 1U);
                s->target_len = st_len;
                s->expiry_ns = expiry_ns;
            }
        } else if ((rtype == 64U || rtype == 65U) && is_resp && in_answer_or_add) { /* SVCB/HTTPS */
            hw_dns_parse_svcb_hints(dns_msg, len, rdata_pos, rdlen,
                                    rname, rlen, expiry_ns,
                                    local_addrs, &naddrs, 32U, (uint8_t)rtype);
        } else if (rtype == 16U || rtype == 10U) { /* TXT / NULL */
            txt_null_bytes += rdlen;
        } else if (rtype == 15U) { /* MX: preference(2) + exchange name */
            if (rdlen < 3U) {
                eng->stats.dns_malformed++;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_DNS_MALFORMED;
                return v;
            }
            char mx_name[256];
            size_t mx_len = 0;
            size_t mp = rdata_pos + 2U;
            if (hw_dns_read_name_bounded(dns_msg, len, rdata_end, &mp,
                                         mx_name, sizeof(mx_name), &mx_len) != 0 ||
                mp != rdata_end) {
                eng->stats.dns_malformed++;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_DNS_MALFORMED;
                return v;
            }
        }
    }

    v.dns_answer_count = parsed_answers;

    /* Commit ONLY in-bailiwick CNAME/SRV-reachable RRsets into IP->Domain cache!
     * Refuses unsolicited QDCOUNT==0 answers and out-of-bailiwick Additional-section cache poisoning! */
    if (is_resp && qdcount >= 1U && qname_len > 0U && naddrs > 0) {
        for (size_t ai = 0; ai < naddrs; ai++) {
            const hw_dns_local_addr_t *a = &local_addrs[ai];

            /* Verify a->owner is in-bailiwick of qname:
             * (1) exact match to qname, OR
             * (2) reachable from qname via local_cnames or persistent dns_cnames, OR
             * (3) matches an Answer SRV target whose owner matches qname. */
            int in_bailiwick = (a->owner_len == qname_len &&
                                hw_strcasecmp_n(a->owner, qname, qname_len) == 0);
            if (!in_bailiwick) {
                /* Forward walk local_cnames from qname */
                const char *cur = qname;
                size_t cur_len = qname_len;
                uint8_t vis_f[16];
                memset(vis_f, 0, sizeof(vis_f));
                for (int depth = 0; depth < 8 && !in_bailiwick; depth++) {
                    int moved = 0;
                    for (size_t ci = 0; ci < ncnames; ci++) {
                        if (vis_f[ci]) continue;
                        if (local_cnames[ci].owner_len == cur_len &&
                            hw_strcasecmp_n(local_cnames[ci].owner, cur, cur_len) == 0) {
                            vis_f[ci] = 1;
                            cur = local_cnames[ci].target;
                            cur_len = local_cnames[ci].target_len;
                            if (cur_len == a->owner_len &&
                                hw_strcasecmp_n(cur, a->owner, a->owner_len) == 0) {
                                in_bailiwick = 1;
                            }
                            moved = 1;
                            break;
                        }
                    }
                    if (!moved) break;
                }
            }
            if (!in_bailiwick) {
                /* Check SRV target glue for qname */
                for (size_t si = 0; si < nsrvs; si++) {
                    if (local_srvs[si].owner_len == qname_len &&
                        hw_strcasecmp_n(local_srvs[si].owner, qname, qname_len) == 0 &&
                        local_srvs[si].target_len == a->owner_len &&
                        hw_strcasecmp_n(local_srvs[si].target, a->owner, a->owner_len) == 0) {
                        in_bailiwick = 1;
                        break;
                    }
                }
            }
            if (!in_bailiwick) {
                /* Check persistent CNAME chain from qname to a->owner */
                uint64_t cur_h = hw_hash_lower_str(eng->seed_lo, eng->seed_hi, qname, qname_len);
                uint64_t oh    = hw_hash_lower_str(eng->seed_lo, eng->seed_hi, a->owner, a->owner_len);
                for (int depth = 0; depth < 8 && !in_bailiwick; depth++) {
                    uint32_t bkt = (uint32_t)(cur_h & (HW_DNS_CNAME_BUCKETS - 1U));
                    const hw_dns_cname_entry_t *cb = &eng->dns_cnames[bkt * HW_DNS_CNAME_WAYS];
                    uint64_t next_h = 0;
                    for (uint32_t w = 0; w < HW_DNS_CNAME_WAYS; w++) {
                        if (cb[w].alias_hash == cur_h && cb[w].expiry_ns >= ctx->now_ns) {
                            next_h = cb[w].target_hash;
                            break;
                        }
                    }
                    if (next_h == 0) break;
                    if (next_h == oh) {
                        in_bailiwick = 1;
                        break;
                    }
                    cur_h = next_h;
                }
            }
            if (!in_bailiwick) {
                continue; /* Refuse out-of-bailiwick cache poisoning RR! */
            }

            /* Bind direct owner name */
            hw_dns_ip_bind_name(eng, a->ip, a->family, a->owner, a->owner_len,
                                ctx->now_ns, a->expiry_ns, 0U, a->qtype);

            /* Walk backward through local CNAME chains (up to depth 8) so
             * app.example.com -> alias.cdn.net -> edge.cloudfront.net -> IP
             * binds ALL aliases cleanly to IP! */
            uint8_t visited_cn[16];
            memset(visited_cn, 0, sizeof(visited_cn));
            const char *cur_target = a->owner;
            size_t cur_tlen = a->owner_len;
            for (int depth = 0; depth < 8; depth++) {
                int found = 0;
                for (size_t ci = 0; ci < ncnames; ci++) {
                    if (visited_cn[ci]) continue;
                    if (local_cnames[ci].target_len == cur_tlen &&
                        hw_strcasecmp_n(local_cnames[ci].target, cur_target, cur_tlen) == 0) {
                        visited_cn[ci] = 1;
                        uint64_t eff_exp = local_cnames[ci].expiry_ns < a->expiry_ns
                                           ? local_cnames[ci].expiry_ns : a->expiry_ns;
                        hw_dns_ip_bind_name(eng, a->ip, a->family,
                                            local_cnames[ci].owner, local_cnames[ci].owner_len,
                                            ctx->now_ns, eff_exp, 1U, a->qtype);
                        cur_target = local_cnames[ci].owner;
                        cur_tlen   = local_cnames[ci].owner_len;
                        found = 1;
                        break;
                    }
                }
                if (!found) break;
            }

            /* Also bind QNAME if it resolved through persistent CNAME cache */
            if (qname_len != a->owner_len || hw_strcasecmp_n(qname, a->owner, qname_len) != 0) {
                uint64_t qh = hw_hash_lower_str(eng->seed_lo, eng->seed_hi, qname, qname_len);
                uint64_t oh = hw_hash_lower_str(eng->seed_lo, eng->seed_hi, a->owner, a->owner_len);
                uint64_t cur_h = qh;
                for (int depth = 0; depth < 8; depth++) {
                    uint32_t bkt = (uint32_t)(cur_h & (HW_DNS_CNAME_BUCKETS - 1U));
                    const hw_dns_cname_entry_t *cb = &eng->dns_cnames[bkt * HW_DNS_CNAME_WAYS];
                    uint64_t next_h = 0;
                    for (uint32_t w = 0; w < HW_DNS_CNAME_WAYS; w++) {
                        if (cb[w].alias_hash == cur_h && cb[w].expiry_ns >= ctx->now_ns) {
                            next_h = cb[w].target_hash;
                            break;
                        }
                    }
                    if (next_h == 0) break;
                    if (next_h == oh) {
                        hw_dns_ip_bind_name(eng, a->ip, a->family, qname, qname_len,
                                            ctx->now_ns, a->expiry_ns, 1U, a->qtype);
                        break;
                    }
                    cur_h = next_h;
                }
            }
        }
    }

    /* 5-Feature DNS Tunneling & Per-Process Multi-Apex DGA Detector */
    if (qname_len == 0) {
        return v;
    }
    if (hw_dns_is_benign_exempt(qname, qname_len, qtype)) {
        v.flags |= HW_PROTO_FLAG_DNS_BENIGN_EXEMPT;
        return v;
    }

    const char *p_str = NULL, *apex_str = NULL;
    size_t p_len = 0, apex_len = 0;
    hw_extract_domain_parts(qname, qname_len, &p_str, &p_len, &apex_str, &apex_len);
    size_t sub_len = (apex_str > qname) ? (size_t)(apex_str - qname - 1) : 0U;

    float ent = (sub_len > 0) ? hw_shannon_entropy(qname, sub_len) : 0.0f;
    v.dns_entropy = ent;

    uint16_t max_lbl = 0;
    uint16_t sub_lbl_cnt = 0;
    int encoded_lbl = (sub_len > 0) ? hw_dns_label_looks_encoded(qname, sub_len, &max_lbl, &sub_lbl_cnt) : 0;

    uint64_t apex_h = hw_hash_lower_str(eng->seed_lo, eng->seed_hi, apex_str, apex_len);
    hw_dns_tun_entry_t *tw = hw_dns_tun_get(eng, apex_h, ctx->proc_id, ctx->now_ns);

    /* Per-process multi-apex DGA NXDOMAIN tracking (catches random1.com, random2.net, ... storms!) */
    hw_dns_proc_dga_t *pd = hw_dns_proc_dga_get(eng, ctx->proc_id, ctx->now_ns);
    if (!is_resp) {
        pd->query_count++;
    } else if (rcode == 3U) {
        pd->nxdomain_count++;
        if (pd->query_count < pd->nxdomain_count) {
            pd->query_count = pd->nxdomain_count;
        }
        uint32_t ab = (uint32_t)(apex_h & 511U);
        pd->nxd_apex_bitmap[ab >> 6] |= (1ULL << (ab & 63U));

        /* Measure SLD randomness (first label of apex_str, e.g. xk92m4p1a8q7b3z2 in .com) */
        const char *dot_in_apex = (const char *)memchr(apex_str, '.', apex_len);
        size_t sld_len = dot_in_apex ? (size_t)(dot_in_apex - apex_str) : apex_len;
        float sld_ent = (sld_len > 0) ? hw_shannon_entropy(apex_str, sld_len) : 0.0f;
        if (ent == 0.0f) {
            v.dns_entropy = sld_ent;
        }
        size_t sld_digits = 0, sld_alphas = 0;
        for (size_t si = 0; si < sld_len; si++) {
            uint8_t c = (uint8_t)apex_str[si];
            if (c >= '0' && c <= '9') sld_digits++;
            else if (c >= 'a' && c <= 'z') sld_alphas++;
        }
        if ((sld_len >= 10U && sld_ent >= 3.05f) ||
            (sld_len >= 12U && sld_digits >= 2U && sld_alphas >= 4U)) {
            pd->high_ent_nxd_count++;
        }
    }

    if (!is_resp) {
        tw->query_count++;
        tw->entropy_sum += ent;
        if (ent > tw->max_entropy) tw->max_entropy = ent;
        if (max_lbl > tw->max_label_len) tw->max_label_len = max_lbl;
        if (sub_len > tw->max_sub_len) tw->max_sub_len = (uint16_t)sub_len;
        if (ent >= 3.55f && sub_len >= 16U) tw->high_ent_count++;
        if (qname_len >= 50U || max_lbl >= 24U || (sub_lbl_cnt >= 4U && sub_len >= 28U)) {
            tw->long_qname_count++;
        }
        if (encoded_lbl) tw->encoded_label_count++;
        if (qtype == 16U || qtype == 10U || qtype == 5U) tw->txt_null_count++;
        if (qtype == 10U) tw->null_qtype_count++;
        tw->query_bytes_sum += (uint32_t)qname_len;

        if (sub_len > 0) {
            uint64_t sh = hw_hash_lower_str(eng->seed_lo, eng->seed_hi, qname, sub_len);
            uint32_t bit = (uint32_t)(sh & 511U);
            tw->sub_bitmap[bit >> 6] |= (1ULL << (bit & 63U));
        }
    } else {
        /* Response path */
        if (rcode == 3U) {
            tw->nxdomain_count++;
            if (tw->query_count < tw->nxdomain_count) {
                tw->query_count = tw->nxdomain_count;
                tw->entropy_sum += ent;
                if (ent > tw->max_entropy) tw->max_entropy = ent;
                if (max_lbl > tw->max_label_len) tw->max_label_len = max_lbl;
                if (sub_len > tw->max_sub_len) tw->max_sub_len = (uint16_t)sub_len;
                if (ent >= 3.55f && sub_len >= 16U) tw->high_ent_count++;
                if (encoded_lbl) tw->encoded_label_count++;
                if (sub_len > 0) {
                    uint64_t sh = hw_hash_lower_str(eng->seed_lo, eng->seed_hi, qname, sub_len);
                    uint32_t bit = (uint32_t)(sh & 511U);
                    tw->sub_bitmap[bit >> 6] |= (1ULL << (bit & 63U));
                }
            }
        }
        tw->txt_null_resp_bytes += txt_null_bytes;
        tw->resp_bytes_sum += len;
        if (txt_null_bytes > 0 && tw->query_count == 0) {
            tw->query_count++;
            tw->txt_null_count++;
            if (sub_len > 0) {
                uint64_t sh = hw_hash_lower_str(eng->seed_lo, eng->seed_hi, qname, sub_len);
                uint32_t bit = (uint32_t)(sh & 511U);
                tw->sub_bitmap[bit >> 6] |= (1ULL << (bit & 63U));
            }
        }
    }

    uint32_t uniq = hw_dns_estimate_unique(tw->sub_bitmap);
    uint32_t proc_uniq_nxd = hw_dns_estimate_unique(pd->nxd_apex_bitmap);
    v.dns_unique_subs = uniq > proc_uniq_nxd ? uniq : proc_uniq_nxd;
    v.dns_nxdomain_count = tw->nxdomain_count > pd->nxdomain_count ? tw->nxdomain_count : pd->nxdomain_count;

    /* Evaluate per-process multi-apex DGA NXDOMAIN storm first */
    float pqcnt = (float)(pd->query_count > 0 ? pd->query_count : 1U);
    float proc_nxd_ratio = (float)pd->nxdomain_count / pqcnt;
    if (pd->nxdomain_count >= 8U && proc_uniq_nxd >= 8U &&
        proc_nxd_ratio >= 0.45f && pd->high_ent_nxd_count >= 6U) {
        v.dns_tunnel_score = 85.0f;
        eng->stats.dns_tunnels_flagged++;
        v.action = HW_PROTO_ACT_BLOCK;
        v.reason = HW_PROTO_REASON_DNS_DGA_NXDOMAIN;
        return v;
    }

    /* Compute 5-feature composite score [0..100] */
    float score = 0.0f;
    float qcnt = (float)(tw->query_count > 0 ? tw->query_count : 1U);
    float avg_ent = tw->entropy_sum / qcnt;
    float enc_ratio = (float)tw->encoded_label_count / qcnt;
    float long_ratio = (float)tw->long_qname_count / qcnt;
    float nxd_ratio = (float)tw->nxdomain_count / qcnt;

    /* Feature 1: Subdomain Shannon Entropy (up to 25 pts; supports multi-label short-chunk via max_sub_len) */
    if (tw->query_count >= 3U && avg_ent >= 3.45f && (tw->max_label_len >= 16U || tw->max_sub_len >= 24U)) {
        float f1 = (avg_ent - 3.20f) * 20.0f;
        if (f1 > 25.0f) f1 = 25.0f;
        score += f1;
    } else if (tw->query_count >= 6U && avg_ent >= 2.90f && tw->max_sub_len >= 32U && enc_ratio >= 0.50f) {
        /* Low-entropy alphabet encoding (e.g. pure numeric 0-9 or 8-char nibble encoding) */
        score += 12.0f;
    }

    /* Feature 2: Encoded (hex/base32/numeric/multi-label-hex) label ratio & query length (up to 28 pts) */
    if (tw->query_count >= 3U && (enc_ratio >= 0.40f || long_ratio >= 0.50f)) {
        float f2 = enc_ratio * 20.0f + long_ratio * 10.0f;
        if (tw->max_label_len >= 40U || tw->max_sub_len >= 40U) f2 += 5.0f;
        if (f2 > 28.0f) f2 = 28.0f;
        score += f2;
    }

    /* Feature 3: Unique-subdomain-per-apex cardinality burst (up to 32 pts for sustained encoded bursts) */
    if (uniq >= 6U && (avg_ent >= 3.40f || enc_ratio >= 0.40f || long_ratio >= 0.50f || tw->txt_null_count >= 3U)) {
        float f3 = (float)uniq * 2.6f;
        float cap3 = (uniq >= 10U && (enc_ratio >= 0.50f || long_ratio >= 0.50f)) ? 32.0f : 25.0f;
        if (f3 > cap3) f3 = cap3;
        score += f3;
    } else if (uniq >= 20U) {
        score += 25.0f;
    }

    /* Feature 4: Per-apex NXDOMAIN / DGA storm (up to 35 pts) */
    int dga_storm = (tw->nxdomain_count >= 8U && nxd_ratio >= 0.45f && uniq >= 6U);
    if (dga_storm) {
        score += 35.0f;
    } else if (tw->nxdomain_count >= 5U && nxd_ratio >= 0.40f) {
        score += 15.0f;
    }

    /* Feature 5: TXT / NULL / CNAME payload density (up to 35 pts) */
    if (tw->null_qtype_count >= 3U && (uniq >= 3U || tw->max_label_len >= 16U)) {
        score += 35.0f; /* QTYPE=NULL tunneling is virtually 0% benign */
    } else if (tw->txt_null_count >= 4U && uniq >= 4U &&
               (tw->txt_null_resp_bytes >= 600U || tw->query_bytes_sum >= 250U)) {
        score += 30.0f;
    } else if (tw->txt_null_resp_bytes >= 1500U && uniq >= 3U) {
        score += 30.0f;
    }

    if (score > 100.0f) {
        score = 100.0f;
    }
    v.dns_tunnel_score = score;

    /* Single-shot long CDN protection: require >= 3 unique subdomains or DGA storm */
    if (dga_storm && score >= 55.0f) {
        eng->stats.dns_tunnels_flagged++;
        v.action = HW_PROTO_ACT_BLOCK;
        v.reason = HW_PROTO_REASON_DNS_DGA_NXDOMAIN;
        return v;
    }
    if (score >= 58.0f && uniq >= 3U) {
        eng->stats.dns_tunnels_flagged++;
        v.action = HW_PROTO_ACT_BLOCK;
        v.reason = HW_PROTO_REASON_DNS_TUNNEL;
        return v;
    }

    return v;
}

/* =========================================================================
 * Section 9: SSH Banner + RFC 4253 SSH_MSG_KEXINIT (HASSH) & Port Coherence
 * ========================================================================= */

static int hw_ssh_read_namelist(const uint8_t *buf, size_t len, size_t *pos,
                                const uint8_t **str_out, uint32_t *slen_out) {
    if (*pos + 4U > len) {
        return -1;
    }
    uint32_t nl = hw_be32(buf + *pos);
    *pos += 4U;
    if (nl > len - *pos) {
        return -1;
    }
    *str_out = buf + *pos;
    *slen_out = nl;
    *pos += nl;
    return 0;
}

/* Parse RFC 4253 SSH_MSG_KEXINIT and compute HASSH (SHA-256 32-hex prefix of kex;enc;mac;comp) */
static int hw_parse_ssh_kexinit(const uint8_t *pkt, size_t avail, uint8_t dir,
                                char hassh_out[40]) {
    if (avail < 6U) {
        return 1; /* Need more bytes */
    }
    uint32_t pkt_len = hw_be32(pkt);
    if (pkt_len < 2U || pkt_len > 35000U) {
        return -1; /* Malformed */
    }
    if (4U + (size_t)pkt_len > avail) {
        return 1; /* Need more bytes */
    }
    uint8_t pad_len = pkt[4];
    if ((size_t)pad_len + 2U > pkt_len) {
        return -1;
    }
    size_t payload_end = 4U + (size_t)pkt_len - (size_t)pad_len;
    uint8_t msg_code = pkt[5];
    if (msg_code != 20U) { /* SSH_MSG_KEXINIT = 20 */
        return -1;
    }
    size_t pos = 6U + 16U; /* skip msg_code + 16-byte cookie */
    if (pos > payload_end) {
        return -1;
    }

    const uint8_t *nl[10];
    uint32_t nlen[10];
    for (int i = 0; i < 10; i++) {
        if (hw_ssh_read_namelist(pkt, payload_end, &pos, &nl[i], &nlen[i]) != 0) {
            return -1;
        }
    }

    /* C2S: kex(0);enc_c2s(2);mac_c2s(4);comp_c2s(6)
     * S2C: kex(0);enc_s2c(3);mac_s2c(5);comp_s2c(7) */
    int i_enc  = (dir == HW_PROTO_DIR_S2C) ? 3 : 2;
    int i_mac  = (dir == HW_PROTO_DIR_S2C) ? 5 : 4;
    int i_comp = (dir == HW_PROTO_DIR_S2C) ? 7 : 6;

    hw_sha256_ctx_t ctx;
    hw_sha256_init(&ctx);
    uint8_t semi = ';';
    hw_sha256_update(&ctx, nl[0], nlen[0]);
    hw_sha256_update(&ctx, &semi, 1U);
    hw_sha256_update(&ctx, nl[i_enc], nlen[i_enc]);
    hw_sha256_update(&ctx, &semi, 1U);
    hw_sha256_update(&ctx, nl[i_mac], nlen[i_mac]);
    hw_sha256_update(&ctx, &semi, 1U);
    hw_sha256_update(&ctx, nl[i_comp], nlen[i_comp]);

    uint8_t digest[32];
    hw_sha256_final(&ctx, digest);
    hw_bytes_to_hex(digest, 16U, hassh_out); /* 32 lowercase hex chars = 128-bit SHA-256 prefix */
    return 0;
}

static int hw_looks_like_http_method_prefix(const uint8_t *p, size_t len) {
    static const char *const methods[] = {
        "GET ", "POST ", "HEAD ", "PUT ", "OPTIONS ", "CONNECT ", "DELETE ", "PATCH "
    };
    for (size_t i = 0; i < sizeof(methods) / sizeof(methods[0]); i++) {
        size_t ml = strlen(methods[i]);
        size_t cmp = len < ml ? len : ml;
        if (cmp > 0 && memcmp(p, methods[i], cmp) == 0) {
            return (len >= ml) ? 2 : 1; /* 2=full method matched, 1=partial prefix */
        }
    }
    return 0;
}

static int hw_http_headers_complete(const uint8_t *p, size_t len) {
    if (len < 4U) return 0;
    for (size_t i = 0; i + 4U <= len; i++) {
        if (p[i] == '\r' && p[i + 1] == '\n' && p[i + 2] == '\r' && p[i + 3] == '\n') {
            return 1;
        }
    }
    return 0;
}

static int hw_looks_like_http_doh(const uint8_t *p, size_t len) {
    if (len < 12U) {
        return 0;
    }
    int is_http = (memcmp(p, "GET ", 4U) == 0 ||
                   memcmp(p, "POST ", 5U) == 0 ||
                   memcmp(p, "HEAD ", 5U) == 0);
    if (!is_http) {
        return 0;
    }
    /* Search for RFC 8484 /dns-query, Google/CF JSON DoH /resolve?, or DoH content types */
    size_t scan = len < 1024U ? len : 1024U;
    for (size_t i = 0; i + 9U <= scan; i++) {
        if (i + 10U <= scan &&
            hw_strcasecmp_n((const char *)(p + i), "/dns-query", 10U) == 0) {
            return 1;
        }
        if (hw_strcasecmp_n((const char *)(p + i), "/resolve?", 9U) == 0) {
            /* Confirm DNS-JSON query parameter (name= or dns-json) */
            for (size_t j = i + 9U; j + 5U <= scan; j++) {
                if (hw_strcasecmp_n((const char *)(p + j), "name=", 5U) == 0) {
                    return 1;
                }
            }
        }
        if (i + 23U <= scan &&
            hw_strcasecmp_n((const char *)(p + i), "application/dns-message", 23U) == 0) {
            return 1;
        }
        if (i + 20U <= scan &&
            hw_strcasecmp_n((const char *)(p + i), "application/dns-json", 20U) == 0) {
            return 1;
        }
    }
    return 0;
}

static int hw_find_embedded_ssh_banner(const uint8_t *p, size_t len, size_t *off_out) {
    if (len >= 4U && memcmp(p, "SSH-", 4U) == 0) {
        *off_out = 0;
        return 1;
    }
    for (size_t i = 0; i + 5U <= len; i++) {
        if (p[i] == '\n' && memcmp(p + i + 1U, "SSH-", 4U) == 0) {
            *off_out = i + 1U;
            return 1;
        }
    }
    return 0;
}

static int hw_looks_like_cleartext_shell(const uint8_t *p, size_t len) {
    if (len < 2U) {
        return 0;
    }
    static const char *const shell_prefixes[] = {
        "sh-", "bash-", "zsh-", "dash-", "root@", "uid=", "/bin/sh",
        "/bin/bash", "$ ", "# ", "whoami", "uname ", "cat /etc/",
        "id\n", "id\r\n"
    };
    for (size_t i = 0; i < sizeof(shell_prefixes) / sizeof(shell_prefixes[0]); i++) {
        size_t sl = strlen(shell_prefixes[i]);
        if (len >= sl && memcmp(p, shell_prefixes[i], sl) == 0) {
            return 1;
        }
    }
    return 0;
}

/* =========================================================================
 * Section 10: Public Hot-Path Inspection Functions (Zero Malloc)
 * ========================================================================= */

hw_proto_verdict_t hw_proto_inspect_tcp(hw_proto_engine_t *eng,
                                        const hw_proto_flow_ctx_t *ctx,
                                        const uint8_t *payload,
                                        uint32_t len) {
    hw_proto_verdict_t v;
    memset(&v, 0, sizeof(v));
    v.action = HW_PROTO_ACT_PASS;
    v.reason = HW_PROTO_REASON_OK;

    if (!eng || !ctx || (!payload && len > 0)) {
        v.action = HW_PROTO_ACT_BLOCK;
        v.reason = HW_PROTO_REASON_TLS_MALFORMED;
        return v;
    }
    eng->stats.tcp_chunks_total++;

    if (len == 0) {
        v.action = HW_PROTO_ACT_NEED_MORE;
        v.reason = HW_PROTO_REASON_NEED_MORE;
        return v;
    }

    /* DNS-over-TCP (port 53): single-chunk fast path + stateful multi-chunk reassembly */
    if (ctx->dst_port == 53U || ctx->src_port == 53U) {
        if (payload[0] == 0x16U && len >= 2U && payload[1] == 0x03U) {
            eng->stats.proto_port_mismatches++;
            v.proto_detected = HW_PROTO_KIND_TLS;
            v.action = HW_PROTO_ACT_BLOCK;
            v.reason = HW_PROTO_REASON_PROTO_PORT_MISMATCH;
            return v;
        }
        uint32_t d_fidx = hw_flow_get_or_alloc_idx(eng, ctx->flow_id, ctx->dir, ctx->now_ns);
        hw_flow_meta_t *dtap = &eng->flow_meta[d_fidx];
        if (dtap->done) {
            return v;
        }
        if (dtap->mode == HW_TAP_MODE_UNKNOWN && dtap->hs_len == 0 && len >= 14U) {
            uint16_t dlen = hw_be16(payload);
            if (dlen >= 12U && (uint32_t)(2U + dlen) <= len) {
                dtap->mode = HW_TAP_MODE_DNS_TCP;
                dtap->done = 1;
                return hw_proto_inspect_dns(eng, ctx, payload + 2U, dlen);
            }
        }
        /* Stateful reassembly for split 2-byte length prefix / fragmented TCP DNS */
        dtap->mode = HW_TAP_MODE_DNS_TCP;
        hw_flow_buf_t *dfbuf = &eng->flow_bufs[d_fidx];
        uint32_t space = HW_PROTO_TLS_WIRE_LIMIT - dtap->hs_len;
        uint32_t take = len < space ? len : space;
        memcpy(dfbuf->buf + dtap->hs_len, payload, take);
        dtap->hs_len = (uint16_t)(dtap->hs_len + take);
        dtap->seen_wire += take;

        if (dtap->hs_len >= 2U && dfbuf->buf[0] == 0x16U && dfbuf->buf[1] == 0x03U) {
            dtap->done = 1;
            eng->stats.proto_port_mismatches++;
            v.proto_detected = HW_PROTO_KIND_TLS;
            v.action = HW_PROTO_ACT_BLOCK;
            v.reason = HW_PROTO_REASON_PROTO_PORT_MISMATCH;
            return v;
        }
        if (dtap->hs_len < 2U) {
            v.proto_detected = HW_PROTO_KIND_DNS;
            v.action = HW_PROTO_ACT_NEED_MORE;
            v.reason = HW_PROTO_REASON_NEED_MORE;
            return v;
        }
        uint16_t dlen = hw_be16(dfbuf->buf);
        if (dlen < 12U || (uint32_t)(2U + dlen) > HW_PROTO_TLS_WIRE_LIMIT) {
            dtap->done = 1;
            eng->stats.dns_malformed++;
            v.proto_detected = HW_PROTO_KIND_DNS;
            v.action = HW_PROTO_ACT_BLOCK;
            v.reason = HW_PROTO_REASON_DNS_MALFORMED;
            return v;
        }
        if (dtap->hs_len < (uint16_t)(2U + dlen)) {
            v.proto_detected = HW_PROTO_KIND_DNS;
            v.action = HW_PROTO_ACT_NEED_MORE;
            v.reason = HW_PROTO_REASON_NEED_MORE;
            return v;
        }
        dtap->done = 1;
        return hw_proto_inspect_dns(eng, ctx, dfbuf->buf + 2U, dlen);
    }

    uint32_t fidx = hw_flow_get_or_alloc_idx(eng, ctx->flow_id, ctx->dir, ctx->now_ns);
    hw_flow_meta_t *tap = &eng->flow_meta[fidx];
    if (tap->done) {
        return v;
    }

    /* Fast zero-copy path for single-record complete TLS ClientHello / ServerHello */
    if (tap->mode == HW_TAP_MODE_UNKNOWN && tap->hs_len == 0 &&
        len >= 9U && payload[0] == 22U && payload[1] == 3U && payload[2] <= 4U) {
        uint16_t rlen = hw_be16(payload + 3U);
        if (rlen >= 4U && (uint32_t)(5U + rlen) <= len && (uint32_t)(5U + rlen) <= HW_PROTO_TLS_WIRE_LIMIT) {
            uint8_t htype = payload[5];
            uint32_t hlen = hw_be24(payload + 6U);
            int expected = (ctx->dir == HW_PROTO_DIR_S2C) ? (htype == 2U) : (htype == 1U);
            if (expected && hlen > 0U && (4U + hlen) <= rlen) {
                hw_tls_parsed_t parsed;
                tap->mode = HW_TAP_MODE_TLS;
                tap->done = 1;
                if (ctx->dir == HW_PROTO_DIR_S2C) {
                    if (hw_parse_tls_server_hello(payload + 9U, hlen, 0, &parsed) != 0) {
                        v.proto_detected = HW_PROTO_KIND_TLS;
                        v.action = HW_PROTO_ACT_BLOCK;
                        v.reason = HW_PROTO_REASON_TLS_MALFORMED;
                        return v;
                    }
                    eng->stats.tls_server_hellos++;
                    v.proto_detected = HW_PROTO_KIND_TLS;
                    v.flags |= HW_PROTO_FLAG_SERVER_HELLO;
                    v.tls_version = parsed.version;
                    v.cipher_count = 1U;
                    v.ext_count = parsed.ext_count;
                    memcpy(v.ja4, parsed.ja4, sizeof(v.ja4));
                    memcpy(v.alpn, parsed.alpn_full, sizeof(v.alpn));
                    return v;
                } else {
                    if (hw_parse_tls_client_hello(payload + 9U, hlen, 0, &parsed) != 0) {
                        v.proto_detected = HW_PROTO_KIND_TLS;
                        v.action = HW_PROTO_ACT_BLOCK;
                        v.reason = HW_PROTO_REASON_TLS_MALFORMED;
                        return v;
                    }
                    eng->stats.tls_client_hellos++;
                    return hw_eval_client_hello(eng, ctx, &parsed, 0, 0U, 0U, 0U, 0U);
                }
            }
        }
    }

    hw_flow_buf_t *fbuf = &eng->flow_bufs[fidx];

    /* Determine protocol mode on initial bytes */
    if (tap->mode == HW_TAP_MODE_UNKNOWN) {
        /* Append initial bytes to inspect magic prefix safely across 1-byte splits */
        uint32_t space = HW_PROTO_TLS_WIRE_LIMIT - tap->hs_len;
        uint32_t take = len < space ? len : space;
        /* Check if this looks like TLS record (0x16 0x03 0x00..0x04) */
        if (tap->hs_len == 0 && payload[0] == 0x16U) {
            if (len == 1U || payload[1] == 0x03U) {
                tap->mode = HW_TAP_MODE_TLS;
                goto handle_tls;
            }
        }
        /* Buffer prefix to distinguish SSH / HTTP DoH / TLS / raw shell */
        memcpy(fbuf->buf + tap->hs_len, payload, take);
        tap->hs_len = (uint16_t)(tap->hs_len + take);
        tap->seen_wire += take;

        /* Re-check TLS if chunk 1 was 0x16 and chunk 2 is 0x03 */
        if (tap->hs_len >= 2U && fbuf->buf[0] == 0x16U && fbuf->buf[1] == 0x03U) {
            /* Feed already buffered bytes into TLS state machine */
            uint8_t saved[HW_PROTO_TLS_WIRE_LIMIT];
            uint16_t slen = tap->hs_len;
            memcpy(saved, fbuf->buf, slen);
            tap->hs_len = 0;
            tap->seen_wire = 0;
            tap->mode = HW_TAP_MODE_TLS;
            payload = saved;
            len = slen;
            goto handle_tls_from_buf;
        }

        /* Check SSH banner prefix ("SSH-") */
        if (tap->hs_len >= 4U && memcmp(fbuf->buf, "SSH-", 4U) == 0) {
            tap->mode = HW_TAP_MODE_SSH;
            goto handle_ssh;
        }
        if (tap->hs_len < 4U && memcmp(fbuf->buf, "SSH-", tap->hs_len) == 0) {
            v.action = HW_PROTO_ACT_NEED_MORE;
            v.reason = HW_PROTO_REASON_NEED_MORE;
            return v;
        }

        /* Check HTTP DoH (/dns-query, /resolve?name=, application/dns-message, application/dns-json) */
        if (hw_looks_like_http_doh(fbuf->buf, tap->hs_len)) {
            tap->done = 1;
            v.proto_detected = HW_PROTO_KIND_HTTP;
            v.flags |= HW_PROTO_FLAG_DOH_ENDPOINT;
            if ((eng->cfg_flags & HW_PROTO_CFG_ENFORCE_DOH_DOT_DOQ) &&
                !hw_doh_allowed_for_profile(eng, ctx->bin_profile, ctx->dst_ip, ctx->family)) {
                eng->stats.doh_dot_doq_blocked++;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_DOH_BYPASS;
                return v;
            }
            return v;
        }

        /* Check cleartext shell / raw non-TLS bytes over TCP 443 */
        int is_shell = hw_looks_like_cleartext_shell(fbuf->buf, tap->hs_len);
        if (is_shell) {
            tap->done = 1;
            eng->stats.proto_port_mismatches++;
            v.proto_detected = HW_PROTO_KIND_RAW;
            v.flags |= HW_PROTO_FLAG_CLEARTEXT_SHELL;
            v.action = HW_PROTO_ACT_BLOCK;
            v.reason = HW_PROTO_REASON_PROTO_PORT_MISMATCH;
            return v;
        }

        if (ctx->dst_port == 443U && ctx->dir == HW_PROTO_DIR_C2S) {
            /* Non-TLS bytes on TCP 443! */
            if (tap->hs_len >= 2U || fbuf->buf[0] != 0x16U) {
                tap->done = 1;
                eng->stats.proto_port_mismatches++;
                v.proto_detected = HW_PROTO_KIND_RAW;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_PROTO_PORT_MISMATCH;
                return v;
            }
            v.action = HW_PROTO_ACT_NEED_MORE;
            v.reason = HW_PROTO_REASON_NEED_MORE;
            return v;
        }

        /* Port 853 DoT non-TLS or unauthorized process */
        if (ctx->dst_port == 853U && (eng->cfg_flags & HW_PROTO_CFG_ENFORCE_DOH_DOT_DOQ)) {
            if (ctx->bin_profile != HW_BIN_RESOLVER ||
                !hw_is_configured_resolver(eng, ctx->dst_ip, ctx->family)) {
                tap->done = 1;
                eng->stats.doh_dot_doq_blocked++;
                v.proto_detected = HW_PROTO_KIND_RAW;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_DOT_DOQ_BYPASS;
                return v;
            }
        }

        /* Check embedded SSH banner after a pre-banner / PROXY / greeting line */
        size_t emb_ssh_off = 0;
        if (hw_find_embedded_ssh_banner(fbuf->buf, tap->hs_len, &emb_ssh_off)) {
            size_t rem = tap->hs_len - emb_ssh_off;
            if (emb_ssh_off > 0) {
                memmove(fbuf->buf, fbuf->buf + emb_ssh_off, rem);
                tap->hs_len = (uint16_t)rem;
            }
            tap->mode = HW_TAP_MODE_SSH;
            goto handle_ssh;
        }

        /* Stateful HTTP header buffering (defeats split-chunk HTTP DoH / CONNECT+SSH!) */
        int http_m = hw_looks_like_http_method_prefix(fbuf->buf, tap->hs_len);
        if (http_m > 0) {
            tap->mode = HW_TAP_MODE_HTTP;
            goto handle_http;
        }

        /* Generic non-TLS TCP stream on non-443 port:
         * Run bare-IP check immediately; if allowed, keep watching initial 512 bytes
         * in HW_TAP_MODE_RAW_WATCH to catch decoy PROXY/greeting before SSH or shell! */
        if (ctx->dir == HW_PROTO_DIR_C2S) {
            hw_proto_verdict_t bv = hw_proto_check_bare_ip(eng, ctx);
            if (bv.action != HW_PROTO_ACT_PASS) {
                tap->done = 1;
                return bv;
            }
        }
        tap->mode = HW_TAP_MODE_RAW_WATCH;
        if (tap->seen_wire >= 512U) {
            tap->done = 1;
        }
        v.proto_detected = HW_PROTO_KIND_RAW;
        return v;
    }

    if (tap->mode == HW_TAP_MODE_HTTP) {
        uint32_t space = (1024U > tap->hs_len) ? (1024U - tap->hs_len) : 0U;
        uint32_t take = len < space ? len : space;
        if (take > 0) {
            memcpy(fbuf->buf + tap->hs_len, payload, take);
            tap->hs_len = (uint16_t)(tap->hs_len + take);
            tap->seen_wire += take;
        }
handle_http:
        v.proto_detected = HW_PROTO_KIND_HTTP;
        if (hw_looks_like_http_doh(fbuf->buf, tap->hs_len)) {
            tap->done = 1;
            v.flags |= HW_PROTO_FLAG_DOH_ENDPOINT;
            if ((eng->cfg_flags & HW_PROTO_CFG_ENFORCE_DOH_DOT_DOQ) &&
                !hw_doh_allowed_for_profile(eng, ctx->bin_profile, ctx->dst_ip, ctx->family)) {
                eng->stats.doh_dot_doq_blocked++;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_DOH_BYPASS;
                return v;
            }
            return v;
        }
        size_t emb_ssh_off = 0;
        if (hw_find_embedded_ssh_banner(fbuf->buf, tap->hs_len, &emb_ssh_off)) {
            size_t rem = tap->hs_len - emb_ssh_off;
            if (emb_ssh_off > 0) {
                memmove(fbuf->buf, fbuf->buf + emb_ssh_off, rem);
                tap->hs_len = (uint16_t)rem;
            }
            tap->mode = HW_TAP_MODE_SSH;
            goto handle_ssh;
        }
        if (hw_http_headers_complete(fbuf->buf, tap->hs_len) || tap->hs_len >= 1024U) {
            /* If HTTP CONNECT tunnel, keep watching subsequent chunks for smuggled SSH/shell */
            int is_connect = (tap->hs_len >= 8U && memcmp(fbuf->buf, "CONNECT ", 8U) == 0);
            if (ctx->dir == HW_PROTO_DIR_C2S) {
                hw_proto_verdict_t bv = hw_proto_check_bare_ip(eng, ctx);
                if (bv.action != HW_PROTO_ACT_PASS) {
                    tap->done = 1;
                    return bv;
                }
            }
            if (is_connect) {
                tap->hs_len = 0;
                tap->seen_wire = 0;
                tap->mode = HW_TAP_MODE_RAW_WATCH;
            } else {
                tap->done = 1;
            }
            return v;
        }
        v.action = HW_PROTO_ACT_NEED_MORE;
        v.reason = HW_PROTO_REASON_NEED_MORE;
        return v;
    }

    if (tap->mode == HW_TAP_MODE_RAW_WATCH) {
        /* Inspect delayed SSH banner, cleartext shell, or DoH after decoy/PROXY preamble */
        if (hw_looks_like_cleartext_shell(payload, len)) {
            tap->done = 1;
            eng->stats.proto_port_mismatches++;
            v.proto_detected = HW_PROTO_KIND_RAW;
            v.flags |= HW_PROTO_FLAG_CLEARTEXT_SHELL;
            v.action = HW_PROTO_ACT_BLOCK;
            v.reason = HW_PROTO_REASON_PROTO_PORT_MISMATCH;
            return v;
        }
        uint32_t space = HW_PROTO_TLS_WIRE_LIMIT - tap->hs_len;
        uint32_t take = len < space ? len : space;
        if (take > 0) {
            memcpy(fbuf->buf + tap->hs_len, payload, take);
            tap->hs_len = (uint16_t)(tap->hs_len + take);
            tap->seen_wire += take;
        }
        size_t emb_ssh_off = 0;
        if (hw_find_embedded_ssh_banner(fbuf->buf, tap->hs_len, &emb_ssh_off)) {
            size_t rem = tap->hs_len - emb_ssh_off;
            if (emb_ssh_off > 0) {
                memmove(fbuf->buf, fbuf->buf + emb_ssh_off, rem);
                tap->hs_len = (uint16_t)rem;
            }
            tap->mode = HW_TAP_MODE_SSH;
            goto handle_ssh;
        }
        if (hw_looks_like_http_doh(fbuf->buf, tap->hs_len)) {
            tap->done = 1;
            v.proto_detected = HW_PROTO_KIND_HTTP;
            v.flags |= HW_PROTO_FLAG_DOH_ENDPOINT;
            if ((eng->cfg_flags & HW_PROTO_CFG_ENFORCE_DOH_DOT_DOQ) &&
                !hw_doh_allowed_for_profile(eng, ctx->bin_profile, ctx->dst_ip, ctx->family)) {
                eng->stats.doh_dot_doq_blocked++;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_DOH_BYPASS;
                return v;
            }
            return v;
        }
        if (tap->seen_wire >= 512U) {
            tap->done = 1;
        }
        v.proto_detected = HW_PROTO_KIND_RAW;
        return v;
    }

    if (tap->mode == HW_TAP_MODE_SSH) {
        uint32_t space = HW_PROTO_TLS_WIRE_LIMIT - tap->hs_len;
        uint32_t take = len < space ? len : space;
        memcpy(fbuf->buf + tap->hs_len, payload, take);
        tap->hs_len = (uint16_t)(tap->hs_len + take);
        tap->seen_wire += take;
        goto handle_ssh;
    }

handle_tls:
handle_tls_from_buf: {
        v.proto_detected = HW_PROTO_KIND_TLS;
        uint32_t budget = (tap->seen_wire < HW_PROTO_TLS_WIRE_LIMIT)
                          ? (HW_PROTO_TLS_WIRE_LIMIT - tap->seen_wire) : 0U;
        uint32_t lim = len < budget ? len : budget;

        for (uint32_t i = 0; i < lim; i++) {
            uint8_t byte = payload[i];
            tap->seen_wire++;

            if (tap->record_left == 0U) {
                tap->record_hdr[tap->record_hdr_len++] = byte;
                if (tap->record_hdr_len == 5U) {
                    uint8_t rtype  = tap->record_hdr[0];
                    uint8_t rmajor = tap->record_hdr[1];
                    uint8_t rminor = tap->record_hdr[2];
                    uint16_t rlen  = hw_be16(tap->record_hdr + 3U);
                    tap->record_hdr_len = 0;

                    if (rtype != 22U || rmajor != 3U || rminor > 4U ||
                        rlen == 0U || rlen > (HW_PROTO_TLS_WIRE_LIMIT - tap->seen_wire)) {
                        tap->done = 1;
                        v.action = HW_PROTO_ACT_BLOCK;
                        v.reason = HW_PROTO_REASON_TLS_MALFORMED;
                        return v;
                    }
                    tap->record_left = rlen;
                }
                continue;
            }

            tap->record_left--;
            if (tap->hs_len >= HW_PROTO_TLS_WIRE_LIMIT) {
                tap->done = 1;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_TLS_MALFORMED;
                return v;
            }
            fbuf->buf[tap->hs_len++] = byte;

            if (tap->hs_len == 4U) {
                uint8_t htype = fbuf->buf[0];
                uint32_t hlen = hw_be24(fbuf->buf + 1U);
                int valid_type = (ctx->dir == HW_PROTO_DIR_S2C) ? (htype == 2U) : (htype == 1U);
                if (!valid_type || hlen == 0U || (4U + hlen) > HW_PROTO_TLS_WIRE_LIMIT) {
                    tap->done = 1;
                    v.action = HW_PROTO_ACT_BLOCK;
                    v.reason = HW_PROTO_REASON_TLS_MALFORMED;
                    return v;
                }
                tap->hs_target = (uint16_t)(4U + hlen);
            }

            if (tap->hs_target > 0 && tap->hs_len == tap->hs_target) {
                hw_tls_parsed_t parsed;
                tap->done = 1;
                if (ctx->dir == HW_PROTO_DIR_S2C) {
                    if (hw_parse_tls_server_hello(fbuf->buf + 4U, tap->hs_target - 4U, 0, &parsed) != 0) {
                        v.action = HW_PROTO_ACT_BLOCK;
                        v.reason = HW_PROTO_REASON_TLS_MALFORMED;
                        return v;
                    }
                    eng->stats.tls_server_hellos++;
                    v.flags |= HW_PROTO_FLAG_SERVER_HELLO;
                    v.tls_version = parsed.version;
                    v.cipher_count = 1U;
                    v.ext_count = parsed.ext_count;
                    memcpy(v.ja4, parsed.ja4, sizeof(v.ja4));
                    memcpy(v.alpn, parsed.alpn_full, sizeof(v.alpn));
                    return v;
                } else {
                    if (hw_parse_tls_client_hello(fbuf->buf + 4U, tap->hs_target - 4U, 0, &parsed) != 0) {
                        v.action = HW_PROTO_ACT_BLOCK;
                        v.reason = HW_PROTO_REASON_TLS_MALFORMED;
                        return v;
                    }
                    eng->stats.tls_client_hellos++;
                    return hw_eval_client_hello(eng, ctx, &parsed, 0, 0U, 0U, 0U, 0U);
                }
            }
        }

        if (tap->seen_wire >= HW_PROTO_TLS_WIRE_LIMIT) {
            tap->done = 1;
            v.action = HW_PROTO_ACT_BLOCK;
            v.reason = HW_PROTO_REASON_TLS_MALFORMED;
            return v;
        }

        v.action = HW_PROTO_ACT_NEED_MORE;
        v.reason = HW_PROTO_REASON_NEED_MORE;
        return v;
    }

handle_ssh: {
        v.proto_detected = HW_PROTO_KIND_SSH;

        /* Find end of SSH banner line (\n) */
        if (!tap->ssh_banner_done) {
            size_t scan_lim = tap->hs_len < 256U ? tap->hs_len : 256U;
            for (size_t i = 0; i < scan_lim; i++) {
                if (fbuf->buf[i] == '\n') {
                    tap->ssh_banner_done = 1;
                    tap->ssh_banner_len = (uint16_t)(i + 1U);
                    break;
                }
            }
            if (!tap->ssh_banner_done) {
                if (tap->hs_len >= 256U) {
                    tap->done = 1;
                    v.action = HW_PROTO_ACT_BLOCK;
                    v.reason = HW_PROTO_REASON_SSH_MALFORMED;
                    return v;
                }
                v.action = HW_PROTO_ACT_NEED_MORE;
                v.reason = HW_PROTO_REASON_NEED_MORE;
                return v;
            }
        }

        /* Copy clean SSH banner (strip \r\n) */
        size_t blen = tap->ssh_banner_len;
        while (blen > 0 && (fbuf->buf[blen - 1U] == '\n' || fbuf->buf[blen - 1U] == '\r')) {
            blen--;
        }
        size_t cpy = blen < (sizeof(v.ssh_banner) - 1U) ? blen : (sizeof(v.ssh_banner) - 1U);
        memcpy(v.ssh_banner, fbuf->buf, cpy);
        v.ssh_banner[cpy] = '\0';

        /* Attempt to parse SSH_MSG_KEXINIT following banner */
        size_t kex_off = tap->ssh_banner_len;
        size_t kex_avail = (tap->hs_len > kex_off) ? (tap->hs_len - kex_off) : 0U;
        int kex_rc = 1;
        if (kex_avail > 0) {
            kex_rc = hw_parse_ssh_kexinit(fbuf->buf + kex_off, kex_avail, ctx->dir, v.hassh);
            if (kex_rc == 0) {
                v.flags |= HW_PROTO_FLAG_SSH_KEX_PARSED;
                eng->stats.ssh_kex_parsed++;
            } else if (kex_rc < 0) {
                tap->done = 1;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_SSH_MALFORMED;
                return v;
            }
        }

        int port_ok = hw_is_ssh_port(eng, ctx->dst_port);

        /* Non-SSH port (e.g., SSH over TCP 443 / 80 / 53): flag immediately even if KEX not yet sent */
        if (!port_ok && ctx->dir == HW_PROTO_DIR_C2S) {
            if (kex_rc == 0 || ctx->dst_port == 443U || ctx->dst_port == 80U || ctx->dst_port == 53U) {
                tap->done = 1;
                eng->stats.proto_port_mismatches++;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_PROTO_PORT_MISMATCH;
                return v;
            }
        }

        /* On configured SSH port, wait for KEXINIT to compute HASSH */
        if (kex_rc == 1) {
            if (tap->hs_len >= HW_PROTO_TLS_WIRE_LIMIT) {
                tap->done = 1;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_SSH_MALFORMED;
                return v;
            }
            v.action = HW_PROTO_ACT_NEED_MORE;
            v.reason = HW_PROTO_REASON_NEED_MORE;
            return v;
        }

        tap->done = 1;

        /* Check Binary-vs-SSH-Stack Coherence (H5) */
        if (ctx->dir == HW_PROTO_DIR_C2S && (eng->cfg_flags & HW_PROTO_CFG_ENFORCE_STACK_COH)) {
            if (ctx->bin_profile != HW_BIN_SSH) {
                eng->stats.ssh_dissonance++;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_SSH_STACK_DISSONANCE;
                return v;
            }
        }
        if (!port_ok && ctx->dir == HW_PROTO_DIR_C2S) {
            eng->stats.proto_port_mismatches++;
            v.action = HW_PROTO_ACT_BLOCK;
            v.reason = HW_PROTO_REASON_PROTO_PORT_MISMATCH;
            return v;
        }

        return v;
    }
}

/* Parse QUIC frames inside decrypted Initial payload and assemble CRYPTO stream */
static int hw_quic_extract_crypto_frames(const uint8_t *pt, size_t pt_len,
                                         hw_flow_meta_t *tap,
                                         hw_flow_buf_t *fbuf,
                                         uint32_t *padding_out) {
    size_t pos = 0;
    uint32_t pad_cnt = 0;

    while (pos < pt_len) {
        uint64_t ftype = 0;
        if (hw_quic_read_varint(pt, pt_len, &pos, &ftype) != 0) {
            return -1;
        }
        if (ftype == 0x00ULL) { /* PADDING */
            pad_cnt++;
            continue;
        }
        if (ftype == 0x01ULL) { /* PING */
            continue;
        }
        if (ftype == 0x02ULL || ftype == 0x03ULL) { /* ACK / ACK_ECN */
            uint64_t largest = 0, delay = 0, range_cnt = 0, first_range = 0;
            if (hw_quic_read_varint(pt, pt_len, &pos, &largest) != 0 ||
                hw_quic_read_varint(pt, pt_len, &pos, &delay) != 0 ||
                hw_quic_read_varint(pt, pt_len, &pos, &range_cnt) != 0 ||
                hw_quic_read_varint(pt, pt_len, &pos, &first_range) != 0) {
                return -1;
            }
            if (range_cnt > 128U) return -1;
            for (uint64_t r = 0; r < range_cnt; r++) {
                uint64_t gap = 0, rlen = 0;
                if (hw_quic_read_varint(pt, pt_len, &pos, &gap) != 0 ||
                    hw_quic_read_varint(pt, pt_len, &pos, &rlen) != 0) {
                    return -1;
                }
            }
            if (ftype == 0x03ULL) {
                uint64_t e1 = 0, e2 = 0, e3 = 0;
                if (hw_quic_read_varint(pt, pt_len, &pos, &e1) != 0 ||
                    hw_quic_read_varint(pt, pt_len, &pos, &e2) != 0 ||
                    hw_quic_read_varint(pt, pt_len, &pos, &e3) != 0) {
                    return -1;
                }
            }
            continue;
        }
        if (ftype == 0x06ULL) { /* CRYPTO frame */
            uint64_t off = 0, clen = 0;
            if (hw_quic_read_varint(pt, pt_len, &pos, &off) != 0 ||
                hw_quic_read_varint(pt, pt_len, &pos, &clen) != 0) {
                return -1;
            }
            if (clen > pt_len - pos) {
                return -1;
            }
            if (off > HW_PROTO_TLS_WIRE_LIMIT || clen > HW_PROTO_TLS_WIRE_LIMIT - off) {
                return -1;
            }
            memcpy(fbuf->buf + off, pt + pos, (size_t)clen);
            for (uint64_t k = off; k < off + clen; k++) {
                fbuf->quic_bitmap[k >> 3] |= (uint8_t)(1U << (k & 7U));
            }
            if ((uint16_t)(off + clen) > tap->quic_max_end) {
                tap->quic_max_end = (uint16_t)(off + clen);
            }
            pos += (size_t)clen;
            continue;
        }
        if (ftype == 0x1cULL || ftype == 0x1dULL) { /* CONNECTION_CLOSE */
            break;
        }
        /* Unknown/unhandled frame inside Initial -> stop scanning */
        break;
    }

    if (padding_out) {
        *padding_out = pad_cnt;
    }
    return 0;
}

static int hw_quic_crypto_range_complete(const hw_flow_buf_t *fbuf, size_t need_len) {
    if (need_len > HW_PROTO_TLS_WIRE_LIMIT) {
        return 0;
    }
    size_t full_bytes = need_len >> 3;
    for (size_t i = 0; i < full_bytes; i++) {
        if (fbuf->quic_bitmap[i] != 0xFFU) {
            return 0;
        }
    }
    size_t rem = need_len & 7U;
    if (rem > 0) {
        uint8_t mask = (uint8_t)((1U << rem) - 1U);
        if ((fbuf->quic_bitmap[full_bytes] & mask) != mask) {
            return 0;
        }
    }
    return 1;
}

/* Single-packet fast-path scan: returns pointer/len if a complete single CRYPTO frame at offset 0 exists */
static int hw_quic_try_fast_crypto(const uint8_t *pt, size_t pt_len,
                                   const uint8_t **ch_ptr, size_t *ch_len,
                                   uint32_t *padding_out) {
    size_t pos = 0;
    uint32_t pad_cnt = 0;
    const uint8_t *found = NULL;
    size_t found_len = 0;
    int crypto_frames = 0;

    while (pos < pt_len) {
        uint64_t ftype = 0;
        if (hw_quic_read_varint(pt, pt_len, &pos, &ftype) != 0) {
            return -1;
        }
        if (ftype == 0x00ULL) { pad_cnt++; continue; }
        if (ftype == 0x01ULL) { continue; }
        if (ftype == 0x02ULL || ftype == 0x03ULL) {
            uint64_t a = 0, b = 0, rc = 0, d = 0;
            if (hw_quic_read_varint(pt, pt_len, &pos, &a) != 0 ||
                hw_quic_read_varint(pt, pt_len, &pos, &b) != 0 ||
                hw_quic_read_varint(pt, pt_len, &pos, &rc) != 0 ||
                hw_quic_read_varint(pt, pt_len, &pos, &d) != 0 || rc > 128U) {
                return -1;
            }
            for (uint64_t r = 0; r < rc; r++) {
                uint64_t g = 0, l = 0;
                if (hw_quic_read_varint(pt, pt_len, &pos, &g) != 0 ||
                    hw_quic_read_varint(pt, pt_len, &pos, &l) != 0) {
                    return -1;
                }
            }
            if (ftype == 0x03ULL) {
                uint64_t e1 = 0, e2 = 0, e3 = 0;
                if (hw_quic_read_varint(pt, pt_len, &pos, &e1) != 0 ||
                    hw_quic_read_varint(pt, pt_len, &pos, &e2) != 0 ||
                    hw_quic_read_varint(pt, pt_len, &pos, &e3) != 0) {
                    return -1;
                }
            }
            continue;
        }
        if (ftype == 0x06ULL) {
            uint64_t off = 0, clen = 0;
            if (hw_quic_read_varint(pt, pt_len, &pos, &off) != 0 ||
                hw_quic_read_varint(pt, pt_len, &pos, &clen) != 0 ||
                clen > pt_len - pos) {
                return -1;
            }
            crypto_frames++;
            if (crypto_frames == 1 && off == 0ULL && clen >= 4U) {
                found = pt + pos;
                found_len = (size_t)clen;
            } else {
                found = NULL;
            }
            pos += (size_t)clen;
            continue;
        }
        break;
    }

    *padding_out = pad_cnt;
    if (found && crypto_frames == 1) {
        uint32_t hlen = hw_be24(found + 1U);
        if (hlen > 0U && (4U + hlen) <= found_len && (4U + hlen) <= HW_PROTO_TLS_WIRE_LIMIT) {
            *ch_ptr = found;
            *ch_len = 4U + hlen;
            return 1;
        }
    }
    return 0;
}

hw_proto_verdict_t hw_proto_inspect_quic(hw_proto_engine_t *eng,
                                         const hw_proto_flow_ctx_t *ctx,
                                         const uint8_t *udp_payload,
                                         uint32_t len) {
    hw_proto_verdict_t v;
    memset(&v, 0, sizeof(v));
    v.action = HW_PROTO_ACT_PASS;
    v.reason = HW_PROTO_REASON_OK;

    if (!eng || !ctx || !udp_payload || len < 28U) {
        v.action = HW_PROTO_ACT_BLOCK;
        v.reason = HW_PROTO_REASON_QUIC_MALFORMED;
        return v;
    }

    /* Port 853 UDP (DoQ) unauthorized check even before unprotecting */
    if ((eng->cfg_flags & HW_PROTO_CFG_ENFORCE_DOH_DOT_DOQ) && ctx->dst_port == 853U) {
        if (ctx->bin_profile != HW_BIN_RESOLVER ||
            !hw_is_configured_resolver(eng, ctx->dst_ip, ctx->family)) {
            eng->stats.doh_dot_doq_blocked++;
            v.proto_detected = HW_PROTO_KIND_QUIC_V1;
            v.action = HW_PROTO_ACT_BLOCK;
            v.reason = HW_PROTO_REASON_DOT_DOQ_BYPASS;
            return v;
        }
    }

    hw_quic_initial_out_t qout;
    int rc = hw_quic_unprotect_initial(udp_payload, len, ctx->dir == HW_PROTO_DIR_S2C, &qout);
    if (rc == -2) {
        eng->stats.quic_initials_auth_fail++;
        v.proto_detected = HW_PROTO_KIND_QUIC_V1;
        v.action = HW_PROTO_ACT_BLOCK;
        v.reason = HW_PROTO_REASON_QUIC_AUTH_FAIL;
        return v;
    }
    if (rc != 0) {
        v.proto_detected = HW_PROTO_KIND_QUIC_V1;
        v.action = HW_PROTO_ACT_BLOCK;
        v.reason = HW_PROTO_REASON_QUIC_MALFORMED;
        return v;
    }

    eng->stats.quic_initials_ok++;
    if (qout.version == HW_QUIC_VERSION_2) {
        eng->stats.quic_v2_ok++;
    } else {
        eng->stats.quic_v1_ok++;
    }

    uint32_t extra_flags = 0;
    if (qout.pkt_consumed < len) {
        extra_flags |= HW_PROTO_FLAG_QUIC_COALESCED;
    }

    /* Fast path: complete single-packet CRYPTO frame at offset 0 (zero slab touch!) */
    const uint8_t *fast_ch = NULL;
    size_t fast_ch_len = 0;
    uint32_t fast_pad = 0;
    int fast_rc = hw_quic_try_fast_crypto(qout.plaintext, qout.plaintext_len,
                                          &fast_ch, &fast_ch_len, &fast_pad);
    if (fast_rc == 1) {
        if (qout.plaintext_len > 0 && fast_pad * 10U > qout.plaintext_len * 8U) {
            extra_flags |= HW_PROTO_FLAG_QUIC_PADDING_HIGH;
        }
        uint8_t htype = fast_ch[0];
        uint32_t hlen = (uint32_t)(fast_ch_len - 4U);
        int expected_type = (ctx->dir == HW_PROTO_DIR_S2C) ? (htype == 2U) : (htype == 1U);
        if (!expected_type) {
            v.proto_detected = (qout.version == HW_QUIC_VERSION_2)
                               ? HW_PROTO_KIND_QUIC_V2 : HW_PROTO_KIND_QUIC_V1;
            v.quic_version = qout.version;
            v.action = HW_PROTO_ACT_BLOCK;
            v.reason = HW_PROTO_REASON_TLS_MALFORMED;
            return v;
        }
        hw_tls_parsed_t parsed;
        if (ctx->dir == HW_PROTO_DIR_S2C) {
            if (hw_parse_tls_server_hello(fast_ch + 4U, hlen, 1, &parsed) != 0) {
                v.proto_detected = (qout.version == HW_QUIC_VERSION_2)
                                   ? HW_PROTO_KIND_QUIC_V2 : HW_PROTO_KIND_QUIC_V1;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_TLS_MALFORMED;
                return v;
            }
            eng->stats.tls_server_hellos++;
            v.proto_detected = (qout.version == HW_QUIC_VERSION_2)
                               ? HW_PROTO_KIND_QUIC_V2 : HW_PROTO_KIND_QUIC_V1;
            v.flags = extra_flags | HW_PROTO_FLAG_SERVER_HELLO;
            v.tls_version = parsed.version;
            v.cipher_count = 1U;
            v.ext_count = parsed.ext_count;
            v.quic_version = qout.version;
            v.quic_pn = qout.pn;
            v.quic_pn_len = qout.pn_len;
            memcpy(v.ja4, parsed.ja4, sizeof(v.ja4));
            memcpy(v.alpn, parsed.alpn_full, sizeof(v.alpn));
            return v;
        }
        if (hw_parse_tls_client_hello(fast_ch + 4U, hlen, 1, &parsed) != 0) {
            v.proto_detected = (qout.version == HW_QUIC_VERSION_2)
                               ? HW_PROTO_KIND_QUIC_V2 : HW_PROTO_KIND_QUIC_V1;
            v.action = HW_PROTO_ACT_BLOCK;
            v.reason = HW_PROTO_REASON_TLS_MALFORMED;
            return v;
        }
        eng->stats.tls_client_hellos++;
        return hw_eval_client_hello(eng, ctx, &parsed, 1,
                                    qout.version, qout.pn, qout.pn_len, extra_flags);
    }

    uint32_t fidx = hw_flow_get_or_alloc_idx(eng, ctx->flow_id, ctx->dir, ctx->now_ns);
    hw_flow_meta_t *tap = &eng->flow_meta[fidx];
    hw_flow_buf_t *fbuf = &eng->flow_bufs[fidx];
    if (tap->mode == HW_TAP_MODE_UNKNOWN) {
        tap->mode = HW_TAP_MODE_QUIC;
        tap->quic_version = qout.version;
        memset(fbuf->quic_bitmap, 0, sizeof(fbuf->quic_bitmap));
    }

    /* Loop across RFC 9000 §12.2 coalesced QUIC Initial packets inside the same UDP datagram! */
    size_t cursor = 0;
    uint32_t last_ver = qout.version;
    uint32_t last_pn = qout.pn;
    uint8_t  last_pn_len = qout.pn_len;
    uint32_t total_pad = 0;
    uint32_t total_pt = 0;

    for (unsigned pkt_iter = 0; pkt_iter < 8U; pkt_iter++) {
        if (pkt_iter > 0U) {
            if (cursor + 28U > len) {
                break;
            }
            /* Only unprotect additional coalesced Long Header Initial packets; stop cleanly on
             * Handshake / 0-RTT / Short Header coalesced packets. */
            uint8_t next_first = udp_payload[cursor];
            if ((next_first & 0xC0U) != 0xC0U) {
                break;
            }
            uint32_t next_ver = hw_be32(udp_payload + cursor + 1U);
            uint8_t next_ptype = (uint8_t)((next_first & 0x30U) >> 4);
            int is_next_init = ((next_ver == HW_QUIC_VERSION_1 && next_ptype == 0x00U) ||
                                (next_ver == HW_QUIC_VERSION_2 && next_ptype == 0x01U));
            if (!is_next_init) {
                break;
            }
            int next_rc = hw_quic_unprotect_initial(udp_payload + cursor,
                                                    (size_t)(len - cursor),
                                                    ctx->dir == HW_PROTO_DIR_S2C,
                                                    &qout);
            if (next_rc == -2) {
                eng->stats.quic_initials_auth_fail++;
                v.proto_detected = (next_ver == HW_QUIC_VERSION_2)
                                   ? HW_PROTO_KIND_QUIC_V2 : HW_PROTO_KIND_QUIC_V1;
                v.quic_version = next_ver;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_QUIC_AUTH_FAIL;
                return v;
            }
            if (next_rc != 0) {
                v.proto_detected = (next_ver == HW_QUIC_VERSION_2)
                                   ? HW_PROTO_KIND_QUIC_V2 : HW_PROTO_KIND_QUIC_V1;
                v.quic_version = next_ver;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_QUIC_MALFORMED;
                return v;
            }
            eng->stats.quic_initials_ok++;
            if (qout.version == HW_QUIC_VERSION_2) {
                eng->stats.quic_v2_ok++;
            } else {
                eng->stats.quic_v1_ok++;
            }
            last_ver = qout.version;
            last_pn = qout.pn;
            last_pn_len = qout.pn_len;
        }

        uint32_t pad_bytes = 0;
        if (hw_quic_extract_crypto_frames(qout.plaintext, qout.plaintext_len, tap, fbuf, &pad_bytes) != 0) {
            v.proto_detected = (last_ver == HW_QUIC_VERSION_2)
                               ? HW_PROTO_KIND_QUIC_V2 : HW_PROTO_KIND_QUIC_V1;
            v.quic_version = last_ver;
            v.quic_pn = last_pn;
            v.quic_pn_len = last_pn_len;
            v.action = HW_PROTO_ACT_BLOCK;
            v.reason = HW_PROTO_REASON_QUIC_MALFORMED;
            return v;
        }
        total_pad += pad_bytes;
        total_pt += qout.plaintext_len;
        cursor += qout.pkt_consumed;

        /* Check if full TLS handshake message is now reassembled in CRYPTO stream */
        if (hw_quic_crypto_range_complete(fbuf, 4U)) {
            uint8_t htype = fbuf->buf[0];
            uint32_t hlen = hw_be24(fbuf->buf + 1U);
            int expected_type = (ctx->dir == HW_PROTO_DIR_S2C) ? (htype == 2U) : (htype == 1U);
            if (!expected_type || hlen == 0U || (4U + hlen) > HW_PROTO_TLS_WIRE_LIMIT) {
                tap->done = 1;
                v.proto_detected = (last_ver == HW_QUIC_VERSION_2)
                                   ? HW_PROTO_KIND_QUIC_V2 : HW_PROTO_KIND_QUIC_V1;
                v.quic_version = last_ver;
                v.action = HW_PROTO_ACT_BLOCK;
                v.reason = HW_PROTO_REASON_TLS_MALFORMED;
                return v;
            }
            if (hw_quic_crypto_range_complete(fbuf, (size_t)(4U + hlen))) {
                if (total_pt > 0 && total_pad * 10U > total_pt * 8U) {
                    extra_flags |= HW_PROTO_FLAG_QUIC_PADDING_HIGH;
                }
                tap->done = 1;
                hw_tls_parsed_t parsed;
                if (ctx->dir == HW_PROTO_DIR_S2C) {
                    if (hw_parse_tls_server_hello(fbuf->buf + 4U, hlen, 1, &parsed) != 0) {
                        v.proto_detected = (last_ver == HW_QUIC_VERSION_2)
                                           ? HW_PROTO_KIND_QUIC_V2 : HW_PROTO_KIND_QUIC_V1;
                        v.action = HW_PROTO_ACT_BLOCK;
                        v.reason = HW_PROTO_REASON_TLS_MALFORMED;
                        return v;
                    }
                    eng->stats.tls_server_hellos++;
                    v.proto_detected = (last_ver == HW_QUIC_VERSION_2)
                                       ? HW_PROTO_KIND_QUIC_V2 : HW_PROTO_KIND_QUIC_V1;
                    v.flags = extra_flags | HW_PROTO_FLAG_SERVER_HELLO;
                    v.tls_version = parsed.version;
                    v.cipher_count = 1U;
                    v.ext_count = parsed.ext_count;
                    v.quic_version = last_ver;
                    v.quic_pn = last_pn;
                    v.quic_pn_len = last_pn_len;
                    memcpy(v.ja4, parsed.ja4, sizeof(v.ja4));
                    memcpy(v.alpn, parsed.alpn_full, sizeof(v.alpn));
                    return v;
                }
                if (hw_parse_tls_client_hello(fbuf->buf + 4U, hlen, 1, &parsed) != 0) {
                    v.proto_detected = (last_ver == HW_QUIC_VERSION_2)
                                       ? HW_PROTO_KIND_QUIC_V2 : HW_PROTO_KIND_QUIC_V1;
                    v.action = HW_PROTO_ACT_BLOCK;
                    v.reason = HW_PROTO_REASON_TLS_MALFORMED;
                    return v;
                }
                eng->stats.tls_client_hellos++;
                return hw_eval_client_hello(eng, ctx, &parsed, 1,
                                            last_ver, last_pn, last_pn_len, extra_flags);
            }
        }
        if (cursor >= len) {
            break;
        }
    }

    if (total_pt > 0 && total_pad * 10U > total_pt * 8U) {
        extra_flags |= HW_PROTO_FLAG_QUIC_PADDING_HIGH;
    }
    v.proto_detected = (last_ver == HW_QUIC_VERSION_2)
                       ? HW_PROTO_KIND_QUIC_V2 : HW_PROTO_KIND_QUIC_V1;
    v.quic_version = last_ver;
    v.quic_pn = last_pn;
    v.quic_pn_len = last_pn_len;
    v.flags = extra_flags;
    v.action = HW_PROTO_ACT_NEED_MORE;
    v.reason = HW_PROTO_REASON_NEED_MORE;
    return v;
}

hw_proto_verdict_t hw_proto_check_bare_ip(hw_proto_engine_t *eng,
                                          const hw_proto_flow_ctx_t *ctx) {
    hw_proto_verdict_t v;
    memset(&v, 0, sizeof(v));
    v.action = HW_PROTO_ACT_PASS;
    v.reason = HW_PROTO_REASON_OK;

    if (!eng || !ctx) {
        return v;
    }

    /* Port 853 DoT / DoQ gate */
    if ((eng->cfg_flags & HW_PROTO_CFG_ENFORCE_DOH_DOT_DOQ) && ctx->dst_port == 853U) {
        if (ctx->bin_profile != HW_BIN_RESOLVER ||
            !hw_is_configured_resolver(eng, ctx->dst_ip, ctx->family)) {
            eng->stats.doh_dot_doq_blocked++;
            v.action = HW_PROTO_ACT_BLOCK;
            v.reason = HW_PROTO_REASON_DOT_DOQ_BYPASS;
            return v;
        }
    }

    /* Known DoH IP on 443/8443/80 gate */
    if ((eng->cfg_flags & HW_PROTO_CFG_ENFORCE_DOH_DOT_DOQ) &&
        (ctx->dst_port == 443U || ctx->dst_port == 8443U || ctx->dst_port == 80U) &&
        hw_is_known_doh_ip(ctx->dst_ip, ctx->family)) {
        v.flags |= HW_PROTO_FLAG_DOH_ENDPOINT;
        if (!hw_doh_allowed_for_profile(eng, ctx->bin_profile, ctx->dst_ip, ctx->family)) {
            eng->stats.doh_dot_doq_blocked++;
            v.action = HW_PROTO_ACT_BLOCK;
            v.reason = HW_PROTO_REASON_DOH_BYPASS;
            return v;
        }
    }

    if (!(eng->cfg_flags & HW_PROTO_CFG_ENFORCE_DNS_BINDING)) {
        return v;
    }

    if (hw_ip_is_exempt_direct(ctx->dst_ip, ctx->family)) {
        v.flags |= HW_PROTO_FLAG_DNS_EXEMPT_IP;
        return v;
    }
    if (hw_bin_is_exempt_direct_ip(ctx->bin_profile) ||
        (ctx->bin_profile == HW_BIN_RESOLVER &&
         hw_is_configured_resolver(eng, ctx->dst_ip, ctx->family))) {
        v.flags |= HW_PROTO_FLAG_DNS_EXEMPT_BIN;
        return v;
    }

    int rc = hw_dns_lookup_internal(eng, ctx->dst_ip, ctx->family, NULL, ctx->now_ns, NULL);
    if (rc > 0) {
        v.flags |= HW_PROTO_FLAG_DNS_MATCHED;
        return v;
    }

    eng->stats.dns_bare_ip_flagged++;
    v.action = HW_PROTO_ACT_BLOCK;
    v.reason = HW_PROTO_REASON_DNS_BYPASS_BARE_IP;
    return v;
}

/* =========================================================================
 * Section 11: Engine Lifecycle, Configuration & Introspection
 * ========================================================================= */

hw_proto_engine_t *hw_proto_create(uint64_t seed_lo, uint64_t seed_hi) {
    hw_proto_engine_t *eng = (hw_proto_engine_t *)calloc(1U, sizeof(hw_proto_engine_t));
    if (!eng) {
        return NULL;
    }
    eng->seed_lo = seed_lo ? seed_lo : 0x485750524f544f31ULL;
    eng->seed_hi = seed_hi ? seed_hi : 0x9e3779b97f4a7c15ULL;
    eng->cfg_flags = HW_PROTO_CFG_DEFAULT;
    eng->ssh_ports[0] = 22U;
    eng->ssh_port_count = 1U;
    eng->stats.slab_bytes = sizeof(hw_proto_engine_t);
    return eng;
}

void hw_proto_destroy(hw_proto_engine_t *eng) {
    if (eng) {
        free(eng);
    }
}

void hw_proto_reset(hw_proto_engine_t *eng) {
    if (!eng) return;
    uint64_t slo = eng->seed_lo;
    uint64_t shi = eng->seed_hi;
    uint32_t cfg = eng->cfg_flags;
    memset(eng, 0, sizeof(*eng));
    eng->seed_lo = slo;
    eng->seed_hi = shi;
    eng->cfg_flags = cfg;
    eng->ssh_ports[0] = 22U;
    eng->ssh_port_count = 1U;
    eng->stats.slab_bytes = sizeof(hw_proto_engine_t);
}

void hw_proto_set_config(hw_proto_engine_t *eng, uint32_t cfg_flags) {
    if (eng) {
        eng->cfg_flags = cfg_flags;
    }
}

int hw_proto_add_resolver(hw_proto_engine_t *eng, const uint8_t ip[16], uint8_t family) {
    if (!eng || !ip || (family != HW_AF_INET && family != HW_AF_INET6)) {
        return -1;
    }
    if (eng->resolver_count >= HW_MAX_RESOLVERS) {
        return -1;
    }
    hw_resolver_entry_t *r = &eng->resolvers[eng->resolver_count++];
    memset(r, 0, sizeof(*r));
    memcpy(r->ip, ip, (family == HW_AF_INET) ? 4U : 16U);
    r->family = family;
    r->active = 1U;
    return 0;
}

int hw_proto_add_ssh_port(hw_proto_engine_t *eng, uint16_t port) {
    if (!eng || port == 0U) {
        return -1;
    }
    for (uint32_t i = 0; i < eng->ssh_port_count; i++) {
        if (eng->ssh_ports[i] == port) {
            return 0;
        }
    }
    if (eng->ssh_port_count >= HW_MAX_SSH_PORTS) {
        return -1;
    }
    eng->ssh_ports[eng->ssh_port_count++] = port;
    return 0;
}

int hw_proto_add_ja4_pin(hw_proto_engine_t *eng, uint8_t bin_profile, const char *ja4) {
    if (!eng || !ja4 || bin_profile >= HW_BIN_COUNT) {
        return -1;
    }
    uint8_t cnt = eng->ja4_pin_counts[bin_profile];
    if (cnt >= HW_MAX_JA4_PINS_PER_BIN) {
        return -1;
    }
    size_t n = strlen(ja4);
    if (n == 0 || n >= 48U) {
        return -1;
    }
    memcpy(eng->ja4_pins[bin_profile][cnt], ja4, n + 1U);
    eng->ja4_pin_counts[bin_profile] = (uint8_t)(cnt + 1U);
    return 0;
}

int hw_proto_add_doh_domain(hw_proto_engine_t *eng, const char *domain) {
    if (!eng || !domain || eng->custom_doh_count >= HW_MAX_CUSTOM_DOH) {
        return -1;
    }
    size_t len = strlen(domain);
    if (len == 0) {
        return -1;
    }
    eng->custom_doh_hashes[eng->custom_doh_count++] =
        hw_hash_lower_str(eng->seed_lo, eng->seed_hi, domain, len);
    return 0;
}

void hw_proto_stats(const hw_proto_engine_t *eng, hw_proto_stats_t *out) {
    if (!eng || !out) return;
    *out = eng->stats;
    out->slab_bytes = sizeof(hw_proto_engine_t);
}

size_t hw_proto_slab_bytes(void) {
    return sizeof(hw_proto_engine_t);
}

/* =========================================================================
 * Section 12: Native C11 Microbenchmark (hw_proto_bench)
 * ========================================================================= */

static uint64_t hw_now_monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int hw_cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

/* Build a realistic TLS 1.3 Firefox ClientHello body (without 5-byte TLS record header) */
static size_t hw_bench_build_ch_handshake(uint8_t *out, const char *sni, const char *alpn_str) {
    uint8_t body[512];
    size_t p = 0;
    /* Legacy version 0x0303 + 32B random */
    body[p++] = 0x03; body[p++] = 0x03;
    for (int i = 0; i < 32; i++) body[p++] = (uint8_t)(0x10 + i);
    body[p++] = 32;
    for (int i = 0; i < 32; i++) body[p++] = (uint8_t)(0x40 + i);

    /* 10 cipher suites */
    static const uint16_t cs[10] = {
        0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0x009c
    };
    hw_put_be16(body + p, 20U); p += 2;
    for (int i = 0; i < 10; i++) { hw_put_be16(body + p, cs[i]); p += 2; }
    body[p++] = 1; body[p++] = 0; /* compression null */

    /* Extensions */
    size_t ext_len_pos = p; p += 2;
    size_t sni_l = strlen(sni);
    hw_put_be16(body + p, 0x0000U); p += 2;
    hw_put_be16(body + p, (uint16_t)(sni_l + 5U)); p += 2;
    hw_put_be16(body + p, (uint16_t)(sni_l + 3U)); p += 2;
    body[p++] = 0x00;
    hw_put_be16(body + p, (uint16_t)sni_l); p += 2;
    memcpy(body + p, sni, sni_l); p += sni_l;

    /* extended_master_secret 0x0017 */
    hw_put_be16(body + p, 0x0017U); p += 2; hw_put_be16(body + p, 0U); p += 2;
    /* renegotiation_info 0xff01 */
    hw_put_be16(body + p, 0xff01U); p += 2; hw_put_be16(body + p, 1U); p += 2; body[p++] = 0;
    /* supported_groups 0x000a */
    hw_put_be16(body + p, 0x000aU); p += 2; hw_put_be16(body + p, 6U); p += 2;
    hw_put_be16(body + p, 4U); p += 2; hw_put_be16(body + p, 0x001dU); p += 2; hw_put_be16(body + p, 0x0017U); p += 2;
    /* ec_point_formats 0x000b */
    hw_put_be16(body + p, 0x000bU); p += 2; hw_put_be16(body + p, 2U); p += 2; body[p++] = 1; body[p++] = 0;
    /* ALPN 0x0010 */
    size_t al = strlen(alpn_str);
    hw_put_be16(body + p, 0x0010U); p += 2; hw_put_be16(body + p, (uint16_t)(al + 3U)); p += 2;
    hw_put_be16(body + p, (uint16_t)(al + 1U)); p += 2; body[p++] = (uint8_t)al;
    memcpy(body + p, alpn_str, al); p += al;
    /* signature_algorithms 0x000d */
    hw_put_be16(body + p, 0x000dU); p += 2; hw_put_be16(body + p, 6U); p += 2;
    hw_put_be16(body + p, 4U); p += 2; hw_put_be16(body + p, 0x0403U); p += 2; hw_put_be16(body + p, 0x0804U); p += 2;
    /* supported_versions 0x002b */
    hw_put_be16(body + p, 0x002bU); p += 2; hw_put_be16(body + p, 5U); p += 2;
    body[p++] = 4; hw_put_be16(body + p, 0x0304U); p += 2; hw_put_be16(body + p, 0x0303U); p += 2;
    /* psk_key_exchange_modes 0x002d */
    hw_put_be16(body + p, 0x002dU); p += 2; hw_put_be16(body + p, 2U); p += 2; body[p++] = 1; body[p++] = 1;
    /* record_size_limit 0x001c */
    hw_put_be16(body + p, 0x001cU); p += 2; hw_put_be16(body + p, 2U); p += 2; hw_put_be16(body + p, 16385U); p += 2;
    /* key_share 0x0033 */
    hw_put_be16(body + p, 0x0033U); p += 2; hw_put_be16(body + p, 2U); p += 2; hw_put_be16(body + p, 0U); p += 2;
    /* quic_transport_parameters 0x0039 */
    hw_put_be16(body + p, 0x0039U); p += 2; hw_put_be16(body + p, 4U); p += 2;
    body[p++] = 0x01; body[p++] = 0x02; body[p++] = 0x40; body[p++] = 0x64;

    hw_put_be16(body + ext_len_pos, (uint16_t)(p - ext_len_pos - 2U));

    out[0] = 0x01; /* ClientHello */
    out[1] = 0x00;
    out[2] = (uint8_t)((p >> 8) & 0xFFU);
    out[3] = (uint8_t)(p & 0xFFU);
    memcpy(out + 4, body, p);
    return 4U + p;
}

/* Build an encrypted RFC 9001/9369 QUIC v1/v2 Initial packet carrying a ClientHello */
static size_t hw_bench_build_quic_initial(uint32_t ver, uint8_t *out) {
    uint8_t ch[512];
    size_t ch_len = hw_bench_build_ch_handshake(ch, "www.example.com", "h3");

    /* Build CRYPTO frame (type 0x06, offset 0, len varint) + small padding */
    uint8_t pt[512];
    size_t pp = 0;
    pt[pp++] = 0x06; /* CRYPTO */
    pt[pp++] = 0x00; /* offset = 0 */
    pt[pp++] = (uint8_t)(0x40U | ((ch_len >> 8) & 0x3FU));
    pt[pp++] = (uint8_t)(ch_len & 0xFFU);
    memcpy(pt + pp, ch, ch_len);
    pp += ch_len;
    while (pp < 320U) pt[pp++] = 0x00;

    static const uint8_t dcid[8] = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
    uint8_t key[16], iv[12], hp[16];
    hw_quic_derive_initial_keys(ver, dcid, 8U, 0U, key, iv, hp);

    uint8_t first = (ver == HW_QUIC_VERSION_2) ? 0xd1U : 0xc1U; /* pn_len = 2 */
    size_t p = 0;
    out[p++] = first;
    hw_put_be32(out + p, ver); p += 4;
    out[p++] = 8U; memcpy(out + p, dcid, 8U); p += 8;
    out[p++] = 0U; /* scid len */
    out[p++] = 0U; /* token len */
    size_t pay_len = 2U + pp + 16U;
    out[p++] = (uint8_t)(0x40U | ((pay_len >> 8) & 0x3FU));
    out[p++] = (uint8_t)(pay_len & 0xFFU);
    size_t pn_off = p;
    out[p++] = 0x00; out[p++] = 0x02; /* PN = 2 */

    uint8_t nonce[12];
    memcpy(nonce, iv, 12U);
    nonce[11] ^= 0x02U;

    uint8_t tag[16];
    hw_aes128_gcm_encrypt(key, nonce, out, p, pt, pp, out + p, tag);
    memcpy(out + p + pp, tag, 16U);

    uint8_t mask[16];
    hw_aes128_ecb_encrypt(hp, out + pn_off + 4U, mask);
    out[0] ^= (uint8_t)(mask[0] & 0x0FU);
    out[pn_off]     ^= mask[1];
    out[pn_off + 1] ^= mask[2];
    return p + pp + 16U;
}

int hw_proto_bench(hw_proto_bench_res_t *out, uint32_t iters) {
    if (!out) {
        return -1;
    }
    if (iters < 100U) iters = 100U;
    if (iters > 5000U) iters = 5000U;

    hw_proto_engine_t *eng = hw_proto_create(0x1111ULL, 0x2222ULL);
    if (!eng) {
        return -1;
    }
    uint64_t *samples = (uint64_t *)malloc((size_t)iters * sizeof(uint64_t));
    if (!samples) {
        hw_proto_destroy(eng);
        return -1;
    }

    /* Build DNS response for www.example.com -> 93.184.216.34 */
    static const uint8_t dns_resp[] = {
        0x12,0x34, 0x81,0x80, 0x00,0x01, 0x00,0x01, 0x00,0x00, 0x00,0x00,
        3,'w','w','w', 7,'e','x','a','m','p','l','e', 3,'c','o','m', 0,
        0x00,0x01, 0x00,0x01,
        0xc0,0x0c, 0x00,0x01, 0x00,0x01, 0x00,0x00,0x0e,0x10, 0x00,0x04,
        93, 184, 216, 34
    };

    /* Build TLS ClientHello record */
    uint8_t tls_rec[520];
    size_t ch_len = hw_bench_build_ch_handshake(tls_rec + 5U, "www.example.com", "h2");
    tls_rec[0] = 0x16; tls_rec[1] = 0x03; tls_rec[2] = 0x01;
    hw_put_be16(tls_rec + 3U, (uint16_t)ch_len);
    uint32_t tls_len = (uint32_t)(5U + ch_len);

    /* Build QUIC v1 and v2 Initial packets */
    uint8_t quic_v1[768], quic_v2[768];
    uint32_t qv1_len = (uint32_t)hw_bench_build_quic_initial(HW_QUIC_VERSION_1, quic_v1);
    uint32_t qv2_len = (uint32_t)hw_bench_build_quic_initial(HW_QUIC_VERSION_2, quic_v2);

    hw_proto_flow_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.family = HW_AF_INET;
    ctx.dst_ip[0] = 93; ctx.dst_ip[1] = 184; ctx.dst_ip[2] = 216; ctx.dst_ip[3] = 34;
    ctx.dst_port = 443U;
    ctx.l4_proto = HW_L4_TCP;
    ctx.bin_profile = HW_BIN_FIREFOX;
    ctx.now_ns = 1000000000000ULL;

    /* Seed DNS cache */
    (void)hw_proto_inspect_dns(eng, &ctx, dns_resp, (uint32_t)sizeof(dns_resp));

    /* Warmup (also stabilizes CPU frequency governor) */
    for (uint32_t i = 0; i < 256U; i++) {
        ctx.flow_id = 1000000ULL + i;
        (void)hw_proto_inspect_tcp(eng, &ctx, tls_rec, tls_len);
        (void)hw_proto_inspect_dns(eng, &ctx, dns_resp, (uint32_t)sizeof(dns_resp));
        ctx.flow_id = 2000000ULL + i;
        (void)hw_proto_inspect_quic(eng, &ctx, quic_v1, qv1_len);
        ctx.flow_id = 3000000ULL + i;
        (void)hw_proto_inspect_quic(eng, &ctx, quic_v2, qv2_len);
    }

    /* 1. TLS ClientHello + JA4 + Coherence benchmark */
    for (uint32_t i = 0; i < iters; i++) {
        ctx.flow_id = 10000ULL + i;
        uint64_t t0 = hw_now_monotonic_ns();
        volatile hw_proto_verdict_t v = hw_proto_inspect_tcp(eng, &ctx, tls_rec, tls_len);
        uint64_t t1 = hw_now_monotonic_ns();
        (void)v;
        samples[i] = t1 - t0;
    }
    qsort(samples, iters, sizeof(uint64_t), hw_cmp_u64);
    out->tls_p50_ns = samples[(iters * 50U) / 100U];
    out->tls_p95_ns = samples[(iters * 95U) / 100U];
    out->tls_p99_ns = samples[(iters * 99U) / 100U];

    /* 2. Wire DNS Parse + RRset Bind + Tunnel Score benchmark */
    for (uint32_t i = 0; i < iters; i++) {
        uint64_t t0 = hw_now_monotonic_ns();
        volatile hw_proto_verdict_t v = hw_proto_inspect_dns(eng, &ctx, dns_resp, (uint32_t)sizeof(dns_resp));
        uint64_t t1 = hw_now_monotonic_ns();
        (void)v;
        samples[i] = t1 - t0;
    }
    qsort(samples, iters, sizeof(uint64_t), hw_cmp_u64);
    out->dns_p50_ns = samples[(iters * 50U) / 100U];
    out->dns_p95_ns = samples[(iters * 95U) / 100U];
    out->dns_p99_ns = samples[(iters * 99U) / 100U];

    /* 3. QUIC v1 Full Initial Decryption + JA4Q + Coherence benchmark */
    ctx.l4_proto = HW_L4_UDP;
    for (uint32_t i = 0; i < iters; i++) {
        ctx.flow_id = 30000ULL + i;
        uint64_t t0 = hw_now_monotonic_ns();
        volatile hw_proto_verdict_t v = hw_proto_inspect_quic(eng, &ctx, quic_v1, qv1_len);
        uint64_t t1 = hw_now_monotonic_ns();
        (void)v;
        samples[i] = t1 - t0;
    }
    qsort(samples, iters, sizeof(uint64_t), hw_cmp_u64);
    out->quic_v1_p50_ns = samples[(iters * 50U) / 100U];
    out->quic_v1_p95_ns = samples[(iters * 95U) / 100U];
    out->quic_v1_p99_ns = samples[(iters * 99U) / 100U];

    /* 4. QUIC v2 Full Initial Decryption + JA4Q + Coherence benchmark */
    for (uint32_t i = 0; i < iters; i++) {
        ctx.flow_id = 50000ULL + i;
        uint64_t t0 = hw_now_monotonic_ns();
        volatile hw_proto_verdict_t v = hw_proto_inspect_quic(eng, &ctx, quic_v2, qv2_len);
        uint64_t t1 = hw_now_monotonic_ns();
        (void)v;
        samples[i] = t1 - t0;
    }
    qsort(samples, iters, sizeof(uint64_t), hw_cmp_u64);
    out->quic_v2_p50_ns = samples[(iters * 50U) / 100U];
    out->quic_v2_p95_ns = samples[(iters * 95U) / 100U];
    out->quic_v2_p99_ns = samples[(iters * 99U) / 100U];

    out->iters = iters;
    out->pad0 = 0;
    out->slab_bytes = sizeof(hw_proto_engine_t);

    free(samples);
    hw_proto_destroy(eng);
    return 0;
}

/* =========================================================================
 * Section 13: Human-Readable Enum Helpers
 * ========================================================================= */

const char *hw_proto_action_name(uint8_t action) {
    switch (action) {
        case HW_PROTO_ACT_PASS:      return "PASS";
        case HW_PROTO_ACT_ALERT:     return "ALERT";
        case HW_PROTO_ACT_BLOCK:     return "BLOCK";
        case HW_PROTO_ACT_NEED_MORE: return "NEED_MORE";
        default:                     return "UNKNOWN";
    }
}

const char *hw_proto_reason_name(uint16_t reason) {
    switch (reason) {
        case HW_PROTO_REASON_OK:                   return "OK";
        case HW_PROTO_REASON_NEED_MORE:            return "NEED_MORE";
        case HW_PROTO_REASON_TLS_MALFORMED:        return "TLS_MALFORMED";
        case HW_PROTO_REASON_TLS_STACK_DISSONANCE: return "TLS_STACK_DISSONANCE";
        case HW_PROTO_REASON_UNAUTH_ECH:           return "UNAUTH_ECH";
        case HW_PROTO_REASON_QUIC_MALFORMED:       return "QUIC_MALFORMED";
        case HW_PROTO_REASON_QUIC_AUTH_FAIL:       return "QUIC_AUTH_FAIL";
        case HW_PROTO_REASON_DOQ_BYPASS:           return "DOQ_BYPASS";
        case HW_PROTO_REASON_DNS_MALFORMED:        return "DNS_MALFORMED";
        case HW_PROTO_REASON_DNS_BYPASS_BARE_IP:   return "DNS_BYPASS_BARE_IP";
        case HW_PROTO_REASON_SNI_DNS_MISMATCH:     return "SNI_DNS_MISMATCH";
        case HW_PROTO_REASON_DNS_TUNNEL:           return "DNS_TUNNEL";
        case HW_PROTO_REASON_DNS_DGA_NXDOMAIN:     return "DNS_DGA_NXDOMAIN";
        case HW_PROTO_REASON_DOT_DOQ_BYPASS:       return "DOT_DOQ_BYPASS";
        case HW_PROTO_REASON_DOH_BYPASS:           return "DOH_BYPASS";
        case HW_PROTO_REASON_PROTO_PORT_MISMATCH:  return "PROTO_PORT_MISMATCH";
        case HW_PROTO_REASON_SSH_STACK_DISSONANCE: return "SSH_STACK_DISSONANCE";
        case HW_PROTO_REASON_SSH_MALFORMED:        return "SSH_MALFORMED";
        default:                                   return "UNKNOWN";
    }
}

const char *hw_proto_bin_name(uint8_t bin_profile) {
    switch (bin_profile) {
        case HW_BIN_GENERIC:   return "GENERIC";
        case HW_BIN_FIREFOX:   return "FIREFOX";
        case HW_BIN_CHROME:    return "CHROME";
        case HW_BIN_CURL:      return "CURL";
        case HW_BIN_APT:       return "APT";
        case HW_BIN_PYTHON:    return "PYTHON";
        case HW_BIN_SSH:       return "SSH";
        case HW_BIN_RESOLVER:  return "RESOLVER";
        case HW_BIN_VPN:       return "VPN";
        case HW_BIN_GAME_P2P:  return "GAME_P2P";
        case HW_BIN_CONTAINER: return "CONTAINER";
        case HW_BIN_UNTRUSTED: return "UNTRUSTED";
        default:               return "UNKNOWN";
    }
}
