/* SPDX-License-Identifier: GPL-2.0-only
 *
 * HearthShell v2 ("HearthRoom") — Zero-Copy mmap Binary Knowledge Atlas Core.
 *
 * Zero heap allocations (malloc/calloc/realloc/free completely absent).
 * Strict C11 (-std=c11 -O3 -Wall -Wextra -Werror), bounds-verified before any
 * lookup pointer is ever returned.
 */

#define _GNU_SOURCE

#include "hs_atlas.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

uint32_t hs_atlas_crc32(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    if (data == NULL) {
        return 0U;
    }
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & 1U);
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

uint32_t hs_atlas_fnv1a(const char *s) {
    uint32_t h = 2166136261U;
    if (s == NULL) {
        return h;
    }
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        h ^= (uint32_t)(*p);
        h *= 16777619U;
    }
    return h;
}

static int check_range(size_t total, uint32_t off, uint64_t count, size_t elem_size) {
    if ((uint64_t)off > (uint64_t)total) {
        return 0;
    }
    uint64_t rem = (uint64_t)total - (uint64_t)off;
    if (elem_size == 0) {
        return 0;
    }
    if (count > rem / (uint64_t)elem_size) {
        return 0;
    }
    return 1;
}

static int valid_str_off(const hs_atlas_t *a, uint32_t off) {
    if (a->str_pool_bytes == 0U || off >= a->str_pool_bytes) {
        return 0;
    }
    /* str_pool_bytes is guaranteed to end with NUL byte during open verification */
    return 1;
}

static int validate_and_bind(const uint8_t *buf, size_t len, int owns_mmap, hs_atlas_t *out) {
    if (buf == NULL || out == NULL || ((uintptr_t)buf & 3U) != 0U ||
        len < sizeof(struct hs_atlas_header) || len > HS_ATLAS_MAX_FILE_BYTES) {
        return -EINVAL;
    }

    struct hs_atlas_header hdr;
    memcpy(&hdr, buf, sizeof(hdr));

    if (hdr.magic[0] != HS_ATLAS_MAGIC_0 ||
        hdr.magic[1] != HS_ATLAS_MAGIC_1 ||
        hdr.magic[2] != HS_ATLAS_MAGIC_2 ||
        hdr.magic[3] != HS_ATLAS_MAGIC_3) {
        return -EINVAL;
    }
    if (hdr.version != HS_ATLAS_VERSION || hdr.header_size != sizeof(struct hs_atlas_header)) {
        return -EINVAL;
    }
    if ((size_t)hdr.total_bytes != len) {
        return -EINVAL;
    }

    /* Power-of-two bucket counts required for fast bitmask probing */
    if (hdr.cmd_hash_buckets == 0U || (hdr.cmd_hash_buckets & (hdr.cmd_hash_buckets - 1U)) != 0U) {
        return -EINVAL;
    }
    if (hdr.cap_hash_buckets == 0U || (hdr.cap_hash_buckets & (hdr.cap_hash_buckets - 1U)) != 0U) {
        return -EINVAL;
    }
    if (hdr.cmd_count >= hdr.cmd_hash_buckets || hdr.cap_count >= hdr.cap_hash_buckets) {
        return -EINVAL;
    }

    /* Alignment and section bounds verification (must start past header) */
    if ((hdr.cmd_table_off & 3U) != 0U ||
        (hdr.flag_table_off & 3U) != 0U ||
        (hdr.cap_table_off & 3U) != 0U ||
        (hdr.cmd_hash_off & 3U) != 0U ||
        (hdr.cap_hash_off & 3U) != 0U ||
        hdr.cmd_table_off < sizeof(struct hs_atlas_header) ||
        hdr.flag_table_off < sizeof(struct hs_atlas_header) ||
        hdr.cap_table_off < sizeof(struct hs_atlas_header) ||
        hdr.cmd_hash_off < sizeof(struct hs_atlas_header) ||
        hdr.cap_hash_off < sizeof(struct hs_atlas_header) ||
        hdr.str_pool_off < sizeof(struct hs_atlas_header)) {
        return -EINVAL;
    }
    if (!check_range(len, hdr.cmd_table_off, hdr.cmd_count, sizeof(struct hs_atlas_cmd_rec)) ||
        !check_range(len, hdr.flag_table_off, hdr.flag_count, sizeof(struct hs_atlas_flag_rec)) ||
        !check_range(len, hdr.cap_table_off, hdr.cap_count, sizeof(struct hs_atlas_cap_rec)) ||
        !check_range(len, hdr.cmd_hash_off, hdr.cmd_hash_buckets, sizeof(uint32_t)) ||
        !check_range(len, hdr.cap_hash_off, hdr.cap_hash_buckets, sizeof(uint32_t)) ||
        !check_range(len, hdr.str_pool_off, hdr.str_pool_bytes, 1U)) {
        return -EINVAL;
    }
    if (hdr.str_pool_bytes == 0U) {
        return -EINVAL;
    }

    /* Integrity CRC32 over payload past the 64-byte header */
    uint32_t computed_crc = hs_atlas_crc32(buf + sizeof(struct hs_atlas_header), len - sizeof(struct hs_atlas_header));
    if (computed_crc != hdr.checksum_crc32) {
        return -EBADMSG;
    }

    const char *pool = (const char *)(buf + hdr.str_pool_off);
    if (pool[hdr.str_pool_bytes - 1U] != '\0') {
        return -EINVAL;
    }

    hs_atlas_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.base = buf;
    tmp.mapped_len = len;
    tmp.cmd_count = hdr.cmd_count;
    tmp.flag_count = hdr.flag_count;
    tmp.cap_count = hdr.cap_count;
    tmp.str_pool_bytes = hdr.str_pool_bytes;
    tmp.cmd_hash_buckets = hdr.cmd_hash_buckets;
    tmp.cap_hash_buckets = hdr.cap_hash_buckets;
    tmp.cmds = (const struct hs_atlas_cmd_rec *)(const void *)(buf + hdr.cmd_table_off);
    tmp.flags = (const struct hs_atlas_flag_rec *)(const void *)(buf + hdr.flag_table_off);
    tmp.caps = (const struct hs_atlas_cap_rec *)(const void *)(buf + hdr.cap_table_off);
    tmp.cmd_hash = (const uint32_t *)(const void *)(buf + hdr.cmd_hash_off);
    tmp.cap_hash = (const uint32_t *)(const void *)(buf + hdr.cap_hash_off);
    tmp.str_pool = pool;
    tmp.owns_mmap = owns_mmap;

    /* Exhaustively verify every table index and string offset up front */
    for (uint32_t i = 0; i < tmp.cmd_count; i++) {
        const struct hs_atlas_cmd_rec *r = &tmp.cmds[i];
        if (!valid_str_off(&tmp, r->name_off) ||
            !valid_str_off(&tmp, r->summary_off) ||
            !valid_str_off(&tmp, r->category_off) ||
            !valid_str_off(&tmp, r->verb_off)) {
            return -EINVAL;
        }
        if ((uint64_t)r->flag_start + (uint64_t)r->flag_count > (uint64_t)tmp.flag_count) {
            return -EINVAL;
        }
    }
    for (uint32_t i = 0; i < tmp.flag_count; i++) {
        const struct hs_atlas_flag_rec *f = &tmp.flags[i];
        if (!valid_str_off(&tmp, f->token_off) ||
            !valid_str_off(&tmp, f->desc_off) ||
            !valid_str_off(&tmp, f->value_slot_off)) {
            return -EINVAL;
        }
    }
    for (uint32_t i = 0; i < tmp.cap_count; i++) {
        const struct hs_atlas_cap_rec *c = &tmp.caps[i];
        if (!valid_str_off(&tmp, c->symbol_off) ||
            !valid_str_off(&tmp, c->domain_off) ||
            !valid_str_off(&tmp, c->desc_off) ||
            !valid_str_off(&tmp, c->mitre_off)) {
            return -EINVAL;
        }
    }
    for (uint32_t i = 0; i < tmp.cmd_hash_buckets; i++) {
        uint32_t idx = tmp.cmd_hash[i];
        if (idx != HS_ATLAS_EMPTY_SLOT && idx >= tmp.cmd_count) {
            return -EINVAL;
        }
    }
    for (uint32_t i = 0; i < tmp.cap_hash_buckets; i++) {
        uint32_t idx = tmp.cap_hash[i];
        if (idx != HS_ATLAS_EMPTY_SLOT && idx >= tmp.cap_count) {
            return -EINVAL;
        }
    }

    *out = tmp;
    return 0;
}

int hs_atlas_open_file(const char *path, hs_atlas_t *out) {
    if (path == NULL || out == NULL) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        int saved = errno;
        close(fd);
        return -saved;
    }
    if (!S_ISREG(st.st_mode) || st.st_size < (off_t)sizeof(struct hs_atlas_header) ||
        (uint64_t)st.st_size > (uint64_t)HS_ATLAS_MAX_FILE_BYTES) {
        close(fd);
        return -EINVAL;
    }

    size_t len = (size_t)st.st_size;
    void *mapped = mmap(NULL, len, PROT_READ, MAP_SHARED, fd, 0);
    int saved = errno;
    close(fd);
    if (mapped == MAP_FAILED) {
        return -saved;
    }

    int rc = validate_and_bind((const uint8_t *)mapped, len, 1, out);
    if (rc != 0) {
        munmap(mapped, len);
        memset(out, 0, sizeof(*out));
        return rc;
    }
    return 0;
}

int hs_atlas_open_memory(const uint8_t *buf, size_t len, hs_atlas_t *out) {
    if (out == NULL) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));
    return validate_and_bind(buf, len, 0, out);
}

void hs_atlas_close(hs_atlas_t *atlas) {
    if (atlas == NULL) {
        return;
    }
    if (atlas->owns_mmap && atlas->base != NULL && atlas->mapped_len > 0) {
        munmap((void *)(uintptr_t)atlas->base, atlas->mapped_len);
    }
    memset(atlas, 0, sizeof(*atlas));
}

int hs_atlas_lookup_cmd(const hs_atlas_t *atlas, const char *name, hs_atlas_cmd_view_t *out) {
    if (atlas == NULL || atlas->base == NULL || name == NULL || name[0] == '\0' || out == NULL) {
        return 0;
    }
    uint32_t mask = atlas->cmd_hash_buckets - 1U;
    uint32_t slot = hs_atlas_fnv1a(name) & mask;
    for (uint32_t probe = 0; probe < atlas->cmd_hash_buckets; probe++) {
        uint32_t idx = atlas->cmd_hash[(slot + probe) & mask];
        if (idx == HS_ATLAS_EMPTY_SLOT) {
            return 0;
        }
        const struct hs_atlas_cmd_rec *r = &atlas->cmds[idx];
        const char *cand = atlas->str_pool + r->name_off;
        if (strcmp(cand, name) == 0) {
            out->name = cand;
            out->summary = atlas->str_pool + r->summary_off;
            out->category = atlas->str_pool + r->category_off;
            out->verb = atlas->str_pool + r->verb_off;
            out->role_mask = r->role_mask;
            out->flag_start = r->flag_start;
            out->flag_count = r->flag_count;
            out->base_impact = r->base_impact;
            out->dsl_kind = r->dsl_kind;
            return 1;
        }
    }
    return 0;
}

int hs_atlas_lookup_flag(
    const hs_atlas_t *atlas,
    uint32_t flag_start,
    uint16_t flag_count,
    const char *token,
    hs_atlas_flag_view_t *out
) {
    if (atlas == NULL || atlas->base == NULL || token == NULL || token[0] == '\0' || out == NULL) {
        return 0;
    }
    if ((uint64_t)flag_start + (uint64_t)flag_count > (uint64_t)atlas->flag_count) {
        return 0;
    }
    for (uint32_t i = 0; i < (uint32_t)flag_count; i++) {
        const struct hs_atlas_flag_rec *f = &atlas->flags[flag_start + i];
        const char *cand = atlas->str_pool + f->token_off;
        if (strcmp(cand, token) == 0) {
            out->token = cand;
            out->desc = atlas->str_pool + f->desc_off;
            out->value_slot = atlas->str_pool + f->value_slot_off;
            out->role_mask = f->role_mask;
            out->impact_delta = f->impact_delta;
            out->arity = f->arity;
            out->reserved = 0U;
            return 1;
        }
    }
    return 0;
}

int hs_atlas_get_flag_at(
    const hs_atlas_t *atlas,
    uint32_t flag_index,
    hs_atlas_flag_view_t *out
) {
    if (atlas == NULL || atlas->base == NULL || out == NULL || flag_index >= atlas->flag_count) {
        return 0;
    }
    const struct hs_atlas_flag_rec *f = &atlas->flags[flag_index];
    out->token = atlas->str_pool + f->token_off;
    out->desc = atlas->str_pool + f->desc_off;
    out->value_slot = atlas->str_pool + f->value_slot_off;
    out->role_mask = f->role_mask;
    out->impact_delta = f->impact_delta;
    out->arity = f->arity;
    out->reserved = 0U;
    return 1;
}

int hs_atlas_lookup_cap(const hs_atlas_t *atlas, const char *symbol, hs_atlas_cap_view_t *out) {
    if (atlas == NULL || atlas->base == NULL || symbol == NULL || symbol[0] == '\0' || out == NULL) {
        return 0;
    }
    uint32_t mask = atlas->cap_hash_buckets - 1U;
    uint32_t slot = hs_atlas_fnv1a(symbol) & mask;
    for (uint32_t probe = 0; probe < atlas->cap_hash_buckets; probe++) {
        uint32_t idx = atlas->cap_hash[(slot + probe) & mask];
        if (idx == HS_ATLAS_EMPTY_SLOT) {
            return 0;
        }
        const struct hs_atlas_cap_rec *c = &atlas->caps[idx];
        const char *cand = atlas->str_pool + c->symbol_off;
        if (strcmp(cand, symbol) == 0) {
            out->symbol = cand;
            out->domain = atlas->str_pool + c->domain_off;
            out->desc = atlas->str_pool + c->desc_off;
            out->mitre = atlas->str_pool + c->mitre_off;
            out->risk_level = c->risk_level;
            out->kind = c->kind;
            out->reserved = 0U;
            out->flags = c->flags;
            return 1;
        }
    }
    return 0;
}
